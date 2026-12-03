/**
 * A signed-in session re-proving its password (changing it, or step-up): wrong passwords are
 * counted per account and client address, against the real routes.
 */
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)
// Not what this file is about, and it would reach out to the network.
vi.mock('../services/breach-check-service.js', () => ({ checkBreachedPassword: async () => 0 }))

const { startRealApp } = await import('../test-support/real-app.js')
const { resetFakeRedis } = await import('../test-support/fake-redis.js')
const harness = await startRealApp()

const PASSWORD = 'Owner-fixture-password-1!'
const HERE = '198.51.100.20'
const ELSEWHERE = '203.0.113.50'
const LOCKOUT_ATTEMPTS = 3
let token: string

const post = (address: string, path: string, body: unknown) =>
  harness.requestFrom(address, path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  })

beforeAll(async () => {
  await harness.createUser({ username: 'owner', password: PASSWORD })
  await harness.prisma.passwordPolicy.create({ data: { name: 'Default Policy', isDefault: true, lockoutAttempts: LOCKOUT_ATTEMPTS, lockoutDurationMin: 15 } })
})
beforeEach(async () => {
  resetFakeRedis()
  token = (await harness.login('owner', PASSWORD)).accessToken
})

describe('POST /auth/step-up', () => {
  it('refuses an address after too many wrong passwords, and only that address', async () => {
    for (let index = 0; index < LOCKOUT_ATTEMPTS; index++)
      expect((await post(ELSEWHERE, '/api/v1/auth/step-up', { password: 'wrong-fixture-password' })).status).toBe(401)
    const refused = await post(ELSEWHERE, '/api/v1/auth/step-up', { password: PASSWORD })
    expect(refused.status).toBe(429)
    expect(await refused.json()).toMatchObject({ error: 'RATE_LIMITED' })
    expect((await post(HERE, '/api/v1/auth/step-up', { password: PASSWORD })).status).toBe(200)
  })

  it('forgets the failures of an address that then gets it right', async () => {
    // Two rounds: four failures in all, inside the address's own budget of five.
    for (let round = 0; round < 2; round++) {
      for (let index = 0; index < LOCKOUT_ATTEMPTS - 1; index++)
        expect((await post(HERE, '/api/v1/auth/step-up', { password: 'wrong-fixture-password' })).status).toBe(401)
      expect((await post(HERE, '/api/v1/auth/step-up', { password: PASSWORD })).status).toBe(200)
    }
  })
})

describe('POST /auth/password', () => {
  const change = (address: string, currentPassword: string, newPassword = 'Another-fixture-password-2!') =>
    post(address, '/api/v1/auth/password', { currentPassword, newPassword })

  it('refuses an address after too many wrong current passwords, and only that address', async () => {
    for (let index = 0; index < LOCKOUT_ATTEMPTS; index++) expect((await change(ELSEWHERE, 'wrong-fixture-password')).status).toBe(401)
    expect((await change(ELSEWHERE, PASSWORD)).status).toBe(429)
    // The password was not changed by the refused request.
    expect((await post(HERE, '/api/v1/auth/step-up', { password: PASSWORD })).status).toBe(200)
  })

  it('throttles wrong current passwords per address, whatever the stored policy allows', async () => {
    await harness.prisma.passwordPolicy.updateMany({ data: { lockoutAttempts: 100 } })
    try {
      for (let index = 0; index < 5; index++) expect((await change(ELSEWHERE, 'wrong-fixture-password')).status).toBe(401)
      const refused = await change(ELSEWHERE, PASSWORD)
      expect(refused.status).toBe(429)
      expect(refused.headers.get('Retry-After')).toBe('300')
    } finally {
      await harness.prisma.passwordPolicy.updateMany({ data: { lockoutAttempts: LOCKOUT_ATTEMPTS } })
    }
  })

  it('still changes the password for somebody who knows the current one', async () => {
    expect((await change(HERE, 'wrong-fixture-password')).status).toBe(401)
    expect((await change(HERE, PASSWORD, 'Another-fixture-password-2!')).status).toBe(200)
    token = (await harness.login('owner', 'Another-fixture-password-2!')).accessToken
    expect((await change(HERE, 'Another-fixture-password-2!', PASSWORD)).status).toBe(200)
  })
})
