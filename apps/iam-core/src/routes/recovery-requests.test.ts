/**
 * Password recovery requests against the real routes: asking again never voids a token already
 * sent, an account has a bounded number pending, and the answer takes as long for an unknown
 * address as for a known one.
 */
import { chmodSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)
vi.mock('../services/breach-check-service.js', () => ({ checkBreachedPassword: async () => 0 }))

const outbox = mkdtempSync(join(tmpdir(), 'oathweave-recovery-outbox-'))
chmodSync(outbox, 0o700)
const { startRealApp } = await import('../test-support/real-app.js')
const { resetFakeRedis } = await import('../test-support/fake-redis.js')
const harness = await startRealApp({ IAM_RECOVERY_OUTBOX_DIRECTORY: outbox })
const { FORGOT_PASSWORD_MIN_RESPONSE_MS, MAX_PENDING_RESET_TOKENS } = await import('./auth.js')

let userId: string
const post = (address: string, path: string, body: unknown) =>
  harness.requestFrom(address, path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
const forgot = (address: string, email: string) => post(address, '/api/v1/auth/forgot-password', { email })
/** The tokens the operator's notification service would have mailed so far. */
const delivered = (): string[] =>
  readdirSync(outbox).map((name) => (JSON.parse(readFileSync(join(outbox, name), 'utf8')) as { token: string }).token)
/** Ask for recovery and return the one token that request put in the outbox. */
async function forgotAndRead(address: string, email: string): Promise<string> {
  const before = new Set(delivered())
  expect((await forgot(address, email)).status).toBe(200)
  const added = delivered().filter((token) => !before.has(token))
  expect(added).toHaveLength(1)
  return added[0]!
}

beforeAll(async () => {
  userId = (await harness.createUser({ username: 'owner', password: 'Owner-fixture-password-1!', email: 'owner@example.com' })).id
})
beforeEach(async () => {
  resetFakeRedis()
  await harness.prisma.passwordResetToken.deleteMany({})
})

describe('POST /auth/forgot-password', () => {
  it('leaves a token already sent usable when somebody asks again', async () => {
    const first = await forgotAndRead('198.51.100.20', 'owner@example.com')
    // Somebody else asks for the same address, from elsewhere.
    const second = await forgotAndRead('203.0.113.50', 'owner@example.com')
    expect(await harness.prisma.passwordResetToken.count({ where: { userId, usedAt: null } })).toBe(2)

    const reset = await post('198.51.100.20', '/api/v1/auth/reset-password', { token: first, newPassword: 'Another-fixture-password-2!' })
    expect(reset.status).toBe(200)
    // The reset ends every other pending token of the account.
    expect(await harness.prisma.passwordResetToken.count({ where: { userId, usedAt: null } })).toBe(0)
    expect((await post('198.51.100.20', '/api/v1/auth/reset-password', { token: second, newPassword: 'Third-fixture-password-3!' })).status).toBe(400)
  })

  it('issues no more than a bounded number of pending tokens for one account, with the same answer', async () => {
    const before = delivered().length
    const answers: unknown[] = []
    for (let index = 0; index < MAX_PENDING_RESET_TOKENS + 2; index++) {
      const response = await forgot(`203.0.113.${index + 1}`, 'owner@example.com')
      expect(response.status).toBe(200)
      answers.push(await response.json())
    }
    expect(new Set(answers.map((answer) => JSON.stringify(answer))).size).toBe(1)
    expect(delivered().length - before).toBe(MAX_PENDING_RESET_TOKENS)
    expect(await harness.prisma.passwordResetToken.count({ where: { userId, usedAt: null } })).toBe(MAX_PENDING_RESET_TOKENS)
  })

  it('answers no sooner for an unknown address than for a known one', async () => {
    const timed = async (email: string) => {
      const started = Date.now()
      const response = await forgot('198.51.100.20', email)
      expect(response.status).toBe(200)
      return { elapsed: Date.now() - started, body: await response.json() }
    }
    const unknown = await timed('nobody@example.com')
    const known = await timed('owner@example.com')
    expect(unknown.body).toEqual(known.body)
    expect(unknown.elapsed).toBeGreaterThanOrEqual(FORGOT_PASSWORD_MIN_RESPONSE_MS - 20)
    expect(known.elapsed).toBeGreaterThanOrEqual(FORGOT_PASSWORD_MIN_RESPONSE_MS - 20)
    expect(Math.abs(known.elapsed - unknown.elapsed)).toBeLessThan(FORGOT_PASSWORD_MIN_RESPONSE_MS)
  })
})
