import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)
vi.mock('../config/env.js', () => ({
  env: { RELAX_AUTH_LIMITS: false, RATE_LIMIT_WINDOW_MS: 900_000, RATE_LIMIT_MAX_ATTEMPTS: 5, REDIS_PREFIX: 'fixture' },
}))

const { resetFakeRedis } = await import('../test-support/fake-redis.js')
const {
  assertClientAuthAllowed,
  recordClientAuthFailure,
  CLIENT_AUTH_MAX_FAILURES_PER_CLIENT,
} = await import('./client-auth-guard.js')

beforeEach(() => resetFakeRedis())

describe('failed client authentications', () => {
  it('are counted per IPv6 /64 network, not per address', async () => {
    // One host that takes a new address in its own /64 for every attempt.
    for (let index = 0; index < CLIENT_AUTH_MAX_FAILURES_PER_CLIENT; index++)
      await recordClientAuthFailure(`2001:db8:1:2::${(index + 1).toString(16)}`, 'fixture-client')
    await expect(assertClientAuthAllowed('2001:db8:1:2:ffff::9', 'fixture-client')).rejects.toMatchObject({ status: 429 })
    // Another network, and an IPv4 client, keep their own counts.
    await expect(assertClientAuthAllowed('2001:db8:1:3::1', 'fixture-client')).resolves.toBeUndefined()
    await expect(assertClientAuthAllowed('198.51.100.20', 'fixture-client')).resolves.toBeUndefined()
  })

  it('still count one IPv4 address on its own', async () => {
    for (let index = 0; index < CLIENT_AUTH_MAX_FAILURES_PER_CLIENT; index++)
      await recordClientAuthFailure('198.51.100.20', 'fixture-client')
    await expect(assertClientAuthAllowed('198.51.100.20', 'fixture-client')).rejects.toMatchObject({ status: 429 })
    await expect(assertClientAuthAllowed('198.51.100.21', 'fixture-client')).resolves.toBeUndefined()
  })
})
