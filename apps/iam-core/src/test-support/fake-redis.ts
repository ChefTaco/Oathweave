/**
 * Just enough of ioredis for the server's limiters, challenge stores and health checks, kept in
 * memory. Test files install it with
 *   vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
 */
import { EventEmitter } from 'node:events'

type Entry = { value: string; expiresAt?: number }
const strings = new Map<string, Entry>()
type Scored = { score: number; member: string }
const sorted = new Map<string, Scored[]>()
const sortedSet = (key: string): Scored[] => sorted.get(key) ?? (sorted.set(key, []), sorted.get(key)!)
const bound = (value: string | number, fallback: number): number => (value === '-inf' || value === '+inf' ? fallback : Number(value))

function addScored(key: string, score: number, member: string | undefined): number {
  const entries = sortedSet(key)
  // A pipeline `zadd` without a member (older tests) always adds; a named member is updated in place.
  const existing = member === undefined ? undefined : entries.find((entry) => entry.member === member)
  if (existing) {
    existing.score = Number(score)
    return 0
  }
  entries.push({ score: Number(score), member: member ?? `anonymous-${entries.length}-${Math.random()}` })
  return 1
}

function removeByScore(key: string, max: string | number): number {
  const entries = sortedSet(key)
  const kept = entries.filter((entry) => entry.score > bound(max, Number.POSITIVE_INFINITY))
  sorted.set(key, kept)
  return entries.length - kept.length
}

/** Remove ranks `start..stop` (inclusive, negative counts from the highest score), as Redis. */
function removeByRank(key: string, start: number, stop: number): number {
  const entries = sortedSet(key).sort((a, b) => a.score - b.score)
  const from = start < 0 ? Math.max(0, entries.length + start) : start
  const to = stop < 0 ? entries.length + stop : Math.min(stop, entries.length - 1)
  if (from > to) return 0
  entries.splice(from, to - from + 1)
  return to - from + 1
}

function live(key: string): Entry | undefined {
  const entry = strings.get(key)
  if (entry?.expiresAt !== undefined && entry.expiresAt <= Date.now()) {
    strings.delete(key)
    return undefined
  }
  return entry
}

export function resetFakeRedis(): void {
  strings.clear()
  sorted.clear()
}

export class FakeRedis extends EventEmitter {
  status = 'ready'
  constructor(..._args: unknown[]) {
    super()
  }
  async connect(): Promise<void> {}
  async quit(): Promise<'OK'> {
    return 'OK'
  }
  disconnect(): void {}
  duplicate(): FakeRedis {
    return new FakeRedis()
  }
  async ping(): Promise<'PONG'> {
    return 'PONG'
  }
  async get(key: string): Promise<string | null> {
    return live(key)?.value ?? null
  }
  async getdel(key: string): Promise<string | null> {
    const value = live(key)?.value ?? null
    strings.delete(key)
    return value
  }
  async del(...keys: string[]): Promise<number> {
    let count = 0
    for (const key of keys) if (strings.delete(key) || sorted.delete(key)) count++
    return count
  }
  async set(key: string, value: string, ...options: (string | number)[]): Promise<'OK' | null> {
    let expiresAt: number | undefined
    let onlyIfAbsent = false
    for (let index = 0; index < options.length; index++) {
      const option = String(options[index]).toUpperCase()
      if (option === 'EX') expiresAt = Date.now() + Number(options[++index]) * 1000
      else if (option === 'PX') expiresAt = Date.now() + Number(options[++index])
      else if (option === 'NX') onlyIfAbsent = true
    }
    if (onlyIfAbsent && live(key)) return null
    strings.set(key, { value: String(value), ...(expiresAt !== undefined ? { expiresAt } : {}) })
    return 'OK'
  }
  /** The TOTP replay script: SET the step when it is newer than the stored one. */
  async eval(_script: string, _keys: number, key: string, step: string, ttl: string): Promise<number> {
    const last = Number(live(key)?.value ?? '-1')
    if (Number(step) <= last) return 0
    strings.set(key, { value: step, expiresAt: Date.now() + Number(ttl) })
    return 1
  }
  async zadd(key: string, score: number, member: string): Promise<number> {
    return addScored(key, score, member)
  }
  async zrem(key: string, ...members: string[]): Promise<number> {
    const entries = sortedSet(key)
    const kept = entries.filter((entry) => !members.includes(entry.member))
    sorted.set(key, kept)
    return entries.length - kept.length
  }
  async zremrangebyscore(key: string, _min: string | number, max: string | number): Promise<number> {
    return removeByScore(key, max)
  }
  async zremrangebyrank(key: string, start: number, stop: number): Promise<number> {
    return removeByRank(key, start, stop)
  }
  async zrangebyscore(key: string, min: string | number, max: string | number): Promise<string[]> {
    const low = bound(min, Number.NEGATIVE_INFINITY)
    const high = bound(max, Number.POSITIVE_INFINITY)
    return sortedSet(key).filter((entry) => entry.score >= low && entry.score <= high).sort((a, b) => a.score - b.score).map((entry) => entry.member)
  }
  /** Whole-set reads only (`0, -1`), which is all the server asks for. */
  async zrange(key: string, _start: number, _stop: number): Promise<string[]> {
    return sortedSet(key).sort((a, b) => a.score - b.score).map((entry) => entry.member)
  }
  async zcard(key: string): Promise<number> {
    return sortedSet(key).length
  }
  async pexpire(): Promise<number> {
    return 1
  }
  async publish(): Promise<number> {
    return 0
  }
  async subscribe(): Promise<number> {
    return 0
  }
  pipeline() {
    const ops: (() => unknown)[] = []
    const chain = {
      zremrangebyscore: (key: string, _min: string | number, max: string | number) => {
        ops.push(() => removeByScore(key, max))
        return chain
      },
      zadd: (key: string, score: number, member?: string) => {
        ops.push(() => addScored(key, score, member))
        return chain
      },
      zremrangebyrank: (key: string, start: number, stop: number) => {
        ops.push(() => removeByRank(key, start, stop))
        return chain
      },
      zcard: (key: string) => {
        ops.push(() => sortedSet(key).length)
        return chain
      },
      pexpire: () => {
        ops.push(() => 1)
        return chain
      },
      expire: () => {
        ops.push(() => 1)
        return chain
      },
      exec: async () => ops.map((op) => [null, op()]),
    }
    return chain
  }
}

export const ioredisModule = { Redis: FakeRedis, default: FakeRedis }

/** The audit queue without BullMQ: events are kept for assertions. */
export const auditEvents: { eventType: string; [key: string]: unknown }[] = []
export const auditQueueModule = {
  redisConnection: new FakeRedis(),
  auditQueue: {
    add: async (_name: string, event: { eventType: string }) => {
      auditEvents.push(event)
      return { id: String(auditEvents.length) }
    },
    close: async () => undefined,
  },
}
