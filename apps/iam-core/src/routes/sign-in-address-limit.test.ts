/** The per-address sign-in limit against the real routes: only failed sign-ins use it up. */
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const { resetFakeRedis } = await import('../test-support/fake-redis.js')
const MAX = 3
const harness = await startRealApp({ RATE_LIMIT_MAX_ATTEMPTS: String(MAX) })

const signIn = (address: string, username: string, password: string) =>
  harness.requestFrom(address, '/api/v1/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }) })

beforeAll(async () => {
  await harness.createUser({ username: 'owner', password: 'owner-fixture-password' })
  // Keep the per-account count out of the way: this file is about the address limit.
  await harness.prisma.passwordPolicy.create({ data: { name: 'Default Policy', isDefault: true, lockoutAttempts: 100, lockoutDurationMin: 15 } })
})
beforeEach(() => resetFakeRedis())

describe('the per-address sign-in limit', () => {
  it('is not used up by correct sign-ins', async () => {
    for (let index = 0; index < MAX * 3; index++)
      expect((await signIn('198.51.100.20', 'owner', 'owner-fixture-password')).status).toBe(200)
  })

  it('refuses an address after RATE_LIMIT_MAX_ATTEMPTS failed sign-ins, whatever account it names', async () => {
    for (let index = 0; index < MAX; index++)
      expect((await signIn('203.0.113.50', `unknown-${index}`, 'wrong-fixture-password')).status).toBe(401)
    const refused = await signIn('203.0.113.50', 'owner', 'owner-fixture-password')
    expect(refused.status).toBe(429)
    expect(refused.headers.get('Retry-After')).toBe('900')
    // Another address is not affected.
    expect((await signIn('198.51.100.20', 'owner', 'owner-fixture-password')).status).toBe(200)
  })
})
