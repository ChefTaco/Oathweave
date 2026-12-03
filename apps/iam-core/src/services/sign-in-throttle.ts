import { createHash, randomUUID } from 'node:crypto'
import { addressKey } from '@hivemagnus/hive-common/rate-limit'
import { redisConnection } from '../queue/audit-queue.js'
import { env } from '../config/env.js'
import { authLimitsRelaxed, MAX_FAILURE_LOCK_MS } from '../config/auth-limits.js'

/**
 * Failed sign-ins, counted so that they cannot be used to lock somebody else out.
 *
 * Only failures are counted (a wrong password, a wrong second-factor code). What refuses a
 * sign-in is keyed on the account together with the client address: after the password policy's
 * `lockoutAttempts` failures from one address for one account, that address is refused for that
 * account for `lockoutDurationMin` minutes, whatever it presents. An IPv6 address counts as its
 * /64 network. Failures from other addresses never refuse anything: once an account has that
 * many recent failures in total, each further password sign-in for it is slowed by a bounded
 * delay (`SIGN_IN_MAX_DELAY_MS` at most), so guessing from many addresses is slower while the
 * right password, a passkey and a second-factor code keep working from everywhere else.
 *
 * A successful sign-in forgets the failures of its own address; an administrator's unlock and a
 * password reset forget all of the account's. Entries leave on their own when the window ends.
 * The address-only limit is the route's rate limiter. An administrator's lock (`lockedUntil`) is a
 * separate, explicit state and still refuses every sign-in.
 *
 * One Redis sorted set per account under `<REDIS_PREFIX>:rl:signin-fail:`, which
 * `scripts/reset-iam-locks.sh` clears with the other limiter keys. The set keeps the newest
 * `MAX_ENTRIES` only, so a flood cannot grow it.
 */

export const SIGN_IN_MAX_DELAY_MS = 3000
const DELAY_STEP_MS = 500
const MAX_ENTRIES = 500
const BLOCK_MARK = 'block'

export interface LockoutPolicy {
  lockoutAttempts: number
  lockoutDurationMin: number
}

export interface SignInThrottleState {
  /** This address has failed too often for this account and is refused until the window ends. */
  readonly blocked: boolean
  /** How long to hold a password sign-in for this account before answering. */
  readonly delayMs: number
}

const OPEN: SignInThrottleState = { blocked: false, delayMs: 0 }

/** Failures from one address that refuse it for the account. At least 1. */
export function failureThreshold(policy: LockoutPolicy): number {
  return Math.max(1, Math.trunc(policy.lockoutAttempts))
}

/** How long failures are remembered and how long a refusal lasts. One minute to one day. */
export function failureWindowMs(policy: LockoutPolicy): number {
  return Math.min(Math.max(1, Math.trunc(policy.lockoutDurationMin)) * 60_000, MAX_FAILURE_LOCK_MS)
}

/** The delay for an account with this many recent failures across all addresses. */
export function signInDelayMs(accountFailures: number, threshold: number): number {
  if (accountFailures < threshold) return 0
  return Math.min(SIGN_IN_MAX_DELAY_MS, (accountFailures - threshold + 1) * DELAY_STEP_MS)
}

/** The key part for a name no account matches, so unknown names are slowed like real ones. */
export function unknownAccountKey(name: string): string {
  return `name:${createHash('sha256').update(name.trim().toLowerCase()).digest('hex').slice(0, 32)}`
}

function redisKey(accountKey: string): string {
  return `${env.REDIS_PREFIX}:rl:signin-fail:${accountKey}`
}

function tally(members: readonly string[], address: string): { own: number; all: number; blocked: boolean } {
  let own = 0
  let all = 0
  let blocked = false
  for (const member of members) {
    const separator = member.lastIndexOf('|')
    const memberAddress = member.slice(0, separator)
    if (member.slice(separator + 1) === BLOCK_MARK) {
      if (memberAddress === address) blocked = true
      continue
    }
    all++
    if (memberAddress === address) own++
  }
  return { own, all, blocked }
}

async function recent(accountKey: string, policy: LockoutPolicy, now: number): Promise<string[]> {
  return redisConnection.zrangebyscore(redisKey(accountKey), now - failureWindowMs(policy) + 1, '+inf')
}

/** What the failures recorded so far mean for a sign-in to this account from this address. */
export async function signInThrottleState(accountKey: string, ip: string, policy: LockoutPolicy): Promise<SignInThrottleState> {
  if (authLimitsRelaxed()) return OPEN
  const counts = tally(await recent(accountKey, policy, Date.now()), addressKey(ip))
  return { blocked: counts.blocked, delayMs: signInDelayMs(counts.all, failureThreshold(policy)) }
}

/**
 * Counts one failed sign-in. Returns when the address became refused for the account by this
 * failure (for the lockout notification), otherwise undefined. Relaxed mode records nothing.
 */
export async function recordSignInFailure(
  accountKey: string,
  ip: string,
  policy: LockoutPolicy,
): Promise<{ attempts: number; blockedUntil: Date | undefined }> {
  if (authLimitsRelaxed()) return { attempts: 0, blockedUntil: undefined }
  const now = Date.now()
  const windowMs = failureWindowMs(policy)
  const key = redisKey(accountKey)
  const address = addressKey(ip)
  await redisConnection.zremrangebyscore(key, '-inf', now - windowMs)
  await redisConnection.zadd(key, now, `${address}|${randomUUID()}`)
  const counts = tally(await recent(accountKey, policy, now), address)
  let blockedUntil: Date | undefined
  if (!counts.blocked && counts.own >= failureThreshold(policy)) {
    await redisConnection.zadd(key, now, `${address}|${BLOCK_MARK}`)
    blockedUntil = new Date(now + windowMs)
  }
  await redisConnection.zremrangebyrank(key, 0, -(MAX_ENTRIES + 1))
  await redisConnection.pexpire(key, windowMs)
  return { attempts: counts.own, blockedUntil }
}

/** A completed sign-in forgets what its own address got wrong for the account. */
export async function clearSignInFailures(accountKey: string, ip: string): Promise<void> {
  const key = redisKey(accountKey)
  const address = addressKey(ip)
  const members = (await redisConnection.zrange(key, 0, -1)).filter((member) => member.slice(0, member.lastIndexOf('|')) === address)
  if (members.length > 0) await redisConnection.zrem(key, ...members)
}

/** An administrator's unlock and a password reset forget every failure of the account. */
export async function clearAccountSignInFailures(accountKey: string): Promise<void> {
  await redisConnection.del(redisKey(accountKey))
}

/** Holds a request for the throttle's delay. */
export function signInDelay(state: SignInThrottleState): Promise<void> {
  if (state.delayMs <= 0) return Promise.resolve()
  return new Promise((resolve) => setTimeout(resolve, state.delayMs))
}
