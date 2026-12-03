import { randomUUID } from 'node:crypto'
import type { Context, MiddlewareHandler } from 'hono'
import { addressKey, createRedisSlidingWindowStore, type SlidingWindowRedis } from '@hivemagnus/hive-common/rate-limit'
import { redisConnection } from '../queue/audit-queue.js'
import { env } from '../config/env.js'
import { authAttemptCeiling } from '../config/auth-limits.js'
import { getClientIp } from '../utils/ip.js'

/**
 * Sliding-window rate limiter backed by Redis: HiveCommon `createRedisSlidingWindowStore()`, one
 * sorted set per key. Every request, refused ones included, is recorded, so a client that keeps
 * retrying stays refused; a refusal's `Retry-After` is the whole window (the newest attempt leaves
 * it last). The window lives in Redis, so it survives restarts and `scripts/reset-iam-locks.sh`
 * clears it (`<REDIS_PREFIX>:rl:*`); each set keeps at most `max + 1` entries. A Redis command
 * error is thrown (a 500 from the error handler), never read as allowed.
 *
 * Keyed by client address (`getClientIp`: HiveCommon `resolveClientAddress()` over
 * `TRUSTED_PROXY_IPS`). An IPv6 client is keyed by its /64 network (HiveCommon `addressKey()`):
 * one host usually holds the whole /64 and would otherwise get a fresh budget per address.
 *
 * `authAttempt` marks credential and second-factor checks, whose ceiling is
 * raised while RELAX_AUTH_LIMITS is on. Other limiters are never relaxed.
 *
 * `failuresOnly` is for the sign-in routes: the attempt is counted when it arrives (so a burst
 * cannot outrun the count) and taken back when the handler reports that it succeeded
 * (`authAttemptSucceeded()`), so only failed attempts use up an address's budget and somebody who
 * signs in correctly is never throttled for it. Refused requests stay counted.
 *
 * The 429 body stays `{ error: 'RATE_LIMITED', message }`, the body clients and the OAuth endpoints
 * have always returned, rather than the Hive error envelope.
 */
export function rateLimitMiddleware(
  opts: {
    windowMs?: number
    max?: number
    keyPrefix?: string
    authAttempt?: boolean
    failuresOnly?: boolean
  } = {},
): MiddlewareHandler {
  const windowMs = opts.windowMs ?? env.RATE_LIMIT_WINDOW_MS
  const configuredMax = opts.max ?? env.RATE_LIMIT_MAX_ATTEMPTS
  const max = opts.authAttempt ? authAttemptCeiling(configuredMax) : configuredMax
  const prefix = opts.keyPrefix ?? 'rl'
  const store = createRedisSlidingWindowStore({
    redis: () => redisConnection as unknown as SlidingWindowRedis,
    windowMs,
    max,
    retryAfter: 'window',
  })

  return async (c, next) => {
    const key = `${env.REDIS_PREFIX}:${prefix}:${addressKey(getClientIp(c))}`
    if (!opts.failuresOnly) {
      const result = await store.consume(key)
      if (!result.allowed) return refused(c, result.retryAfterMs)
      return next()
    }

    const attempt = await countAttempt(key, windowMs, max)
    if (!attempt.allowed) return refused(c, windowMs)
    await next()
    if (c.get('authAttemptSucceeded')) await attempt.takeBack()
    return undefined
  }
}

declare module 'hono' {
  interface ContextVariableMap {
    authAttemptSucceeded?: boolean
  }
}

/** Called by a sign-in handler once the caller has proved who they are. */
export function authAttemptSucceeded(c: Context): void {
  c.set('authAttemptSucceeded', true)
}

function refused(c: Context, retryAfterMs: number): Response {
  c.header('Retry-After', String(Math.ceil(retryAfterMs / 1000)))
  return c.json(
    { error: 'RATE_LIMITED', message: 'Too many requests. Please try again later.' },
    429,
  )
}

/**
 * The same sliding window as the HiveCommon store (same commands, same key), recording a member
 * this process can remove again. A Redis error is thrown, never read as allowed.
 */
async function countAttempt(key: string, windowMs: number, max: number): Promise<{ allowed: boolean; takeBack: () => Promise<void> }> {
  const now = Date.now()
  const member = `${now}-${randomUUID()}`
  const pipeline = redisConnection.pipeline()
  pipeline.zremrangebyscore(key, '-inf', now - windowMs)
  pipeline.zadd(key, now, member)
  pipeline.zremrangebyrank(key, 0, -(max + 2))
  pipeline.zcard(key)
  pipeline.pexpire(key, windowMs)
  const replies = await pipeline.exec()
  if (!Array.isArray(replies)) throw new Error('The rate-limit pipeline was discarded')
  for (const reply of replies) if (reply[0]) throw reply[0]
  const count = replies[3]?.[1]
  if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) throw new Error('The rate-limit pipeline returned an unreadable count')
  return {
    allowed: count <= max,
    takeBack: async () => {
      // A failed removal only leaves the limiter stricter than it needs to be.
      try {
        await redisConnection.zrem(key, member)
      } catch {
        // ignored
      }
    },
  }
}
