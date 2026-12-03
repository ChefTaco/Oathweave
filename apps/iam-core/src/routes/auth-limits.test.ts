import { Hono, type Context, type Next } from 'hono'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({
  env: {
    RELAX_AUTH_LIMITS: false,
    RATE_LIMIT_WINDOW_MS: 900_000,
    RATE_LIMIT_MAX_ATTEMPTS: 5,
    REDIS_PREFIX: 'fixture',
    JWT_ISSUER: 'https://identity.example.com',
    JWT_ACCESS_TTL: 900,
    NODE_ENV: 'test',
  },
  redisCount: 0,
  user: {
    findFirst: vi.fn(),
    findUnique: vi.fn(),
    update: vi.fn(async () => ({})),
    updateMany: vi.fn(async () => ({ count: 1 })),
  },
  passwordPolicy: {
    findFirst: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    updateMany: vi.fn(),
    upsert: vi.fn(),
    delete: vi.fn(),
    deleteMany: vi.fn(),
  },
  throttle: { blocked: false, delayMs: 0 },
  recordFailure: vi.fn(async (): Promise<{ attempts: number; blockedUntil: Date | undefined }> => ({ attempts: 1, blockedUntil: undefined })),
  clearFailures: vi.fn(async () => {}),
  verifyPassword: vi.fn(async () => false),
  dummyVerify: vi.fn(async () => false as const),
  publish: vi.fn(async () => {}),
  audit: vi.fn(async () => {}),
}))
vi.mock('../config/env.js', () => ({ env: state.env }))
vi.mock('../db/client.js', () => ({
  prisma: { user: state.user, passwordPolicy: state.passwordPolicy },
}))
vi.mock('../queue/audit-queue.js', () => ({
  redisConnection: {
    pipeline: () => ({
      zremrangebyscore: () => undefined,
      zadd: () => undefined,
      zremrangebyrank: () => undefined,
      zcard: () => undefined,
      pexpire: () => undefined,
      exec: async () => [[null, 0], [null, 1], [null, 0], [null, ++state.redisCount], [null, 1]],
    }),
    set: vi.fn(),
  },
}))
vi.mock('../utils/ip.js', () => ({ getClientIp: () => '203.0.113.7' }))
// The counting itself is covered by services/sign-in-throttle.test.ts and, against the real
// routes, by routes/sign-in-throttle.test.ts. Here the routes are checked against its answers.
vi.mock('../services/sign-in-throttle.js', () => ({
  signInThrottleState: async () => (state.env.RELAX_AUTH_LIMITS ? { blocked: false, delayMs: 0 } : state.throttle),
  signInDelay: async () => {},
  recordSignInFailure: (...args: unknown[]) =>
    state.env.RELAX_AUTH_LIMITS ? Promise.resolve({ attempts: 0, blockedUntil: undefined }) : (state.recordFailure as (...a: unknown[]) => Promise<unknown>)(...args),
  clearSignInFailures: state.clearFailures,
  clearAccountSignInFailures: state.clearFailures,
  unknownAccountKey: (name: string) => `name:${name}`,
}))
vi.mock('../middleware/auth.js', () => ({
  authMiddleware: async (_c: Context, next: Next) => next(),
}))
vi.mock('../middleware/browser-session.js', () => ({
  browserAuthorization: async (_c: Context, next: Next) => next(),
}))
vi.mock('../services/login-challenge.js', () => ({
  loginChallengeUser: async () => 'fake-user',
  consumeLoginChallenge: async () => {},
}))
vi.mock('../services/mfa-service.js', () => ({
  verifyTotpCode: () => false,
  consumeTotpCode: async () => false,
  verifyBackupCode: async () => -1,
  generateTotpSecret: vi.fn(),
  generateBackupCodes: vi.fn(),
}))
vi.mock('../services/password-service.js', () => ({
  verifyPassword: state.verifyPassword,
  verifyAgainstDummyHash: state.dummyVerify,
  hashPassword: vi.fn(),
}))
vi.mock('../services/audit-service.js', () => ({ logAuditEvent: state.audit }))
vi.mock('../services/event-bus.js', () => ({
  eventBus: { publish: state.publish },
}))
vi.mock('../services/token-service.js', () => ({
  issueTokenPair: vi.fn(),
  rotateRefreshToken: vi.fn(),
  revokeRefreshToken: vi.fn(),
}))
vi.mock('../services/session-service.js', () => ({
  createSession: vi.fn(),
  revokeSession: vi.fn(),
}))
vi.mock('../services/session-risk-service.js', () => ({
  computeSessionRisk: vi.fn(),
}))
vi.mock('../services/breach-check-service.js', () => ({
  checkBreachedPassword: vi.fn(),
}))
vi.mock('../services/recovery-delivery.js', () => ({
  recoveryOutbox: vi.fn(async () => '/opt/example/recovery'),
  deliverPasswordRecovery: vi.fn(),
}))
vi.mock('../services/step-up-mfa.js', () => ({
  stepUpPasskeyOptions: vi.fn(),
  verifyStepUpPasskey: vi.fn(),
}))
vi.mock('../middleware/step-up.js', () => ({
  completeStepUp: vi.fn(),
  requireStepUp: () => async (_c: Context, next: Next) => next(),
}))
vi.mock('../middleware/recent-session.js', () => ({
  requireRecentSession: async (_c: Context, next: Next) => next(),
}))
vi.mock('../utils/keys.js', () => ({
  getPrivateKey: vi.fn(),
  getPublicKeyPem: vi.fn(),
  getPublicKey: vi.fn(),
}))

const storedPolicy = {
  id: 'fake-policy',
  name: 'Default Policy',
  isDefault: true,
  minLength: 12,
  maxLength: 128,
  requireUppercase: true,
  requireLowercase: true,
  requireNumbers: true,
  requireSpecial: true,
  maxAgeDays: 0,
  historyCount: 5,
  lockoutAttempts: 5,
  lockoutDurationMin: 30,
}
const account = {
  id: 'fake-user',
  email: 'alice@example.com',
  username: 'alice',
  active: true,
  passwordHash: 'fake-password-hash',
  failedAttempts: 0,
  lockedUntil: null as Date | null,
  mfaEnabled: true,
  mfaSecret: 'fake-mfa-secret',
  mfaVerifiedAt: new Date(0),
  mfaBackupCodes: '[]',
  passwordChangedAt: null,
  allowedIps: '[]',
  roles: [],
  webauthnCredentials: [],
}

/** Route limits are fixed at import, so each mode loads its own router. */
async function application(relaxed: boolean) {
  state.env.RELAX_AUTH_LIMITS = relaxed
  vi.resetModules()
  const { authRouter } = await import('./auth.js')
  const { passwordPolicyRouter } = await import('./password-policy.js')
  const { errorHandler } = await import('../middleware/error-handler.js')
  const app = new Hono()
  app.onError(errorHandler)
  app.route('/auth', authRouter)
  app.route('/password-policy', passwordPolicyRouter)
  return app
}
const post = (app: Hono, path: string, body: unknown) =>
  app.request(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
const badPassword = (app: Hono) =>
  post(app, '/auth/login', { username: 'alice', password: 'obviously-wrong' })
const badCode = (app: Hono) =>
  post(app, '/auth/mfa/challenge', {
    mfaToken: 'fake-token',
    code: '000000',
  })

function assertPolicyUnwritten() {
  for (const write of [
    state.passwordPolicy.create,
    state.passwordPolicy.update,
    state.passwordPolicy.updateMany,
    state.passwordPolicy.upsert,
    state.passwordPolicy.delete,
    state.passwordPolicy.deleteMany,
  ])
    expect(write).not.toHaveBeenCalled()
}

beforeEach(() => {
  vi.clearAllMocks()
  state.redisCount = 0
  state.user.findFirst.mockResolvedValue({ ...account })
  state.user.findUnique.mockResolvedValue({ ...account })
  state.passwordPolicy.findFirst.mockResolvedValue(storedPolicy)
  state.verifyPassword.mockResolvedValue(false)
  state.throttle = { blocked: false, delayMs: 0 }
  state.recordFailure.mockResolvedValue({ attempts: 1, blockedUntil: undefined })
})

describe('failed passwords by default', () => {
  it('count against the account and client address, and never lock the account', async () => {
    const app = await application(false)
    expect((await badPassword(app)).status).toBe(401)
    expect(state.recordFailure).toHaveBeenLastCalledWith('fake-user', '203.0.113.7', expect.objectContaining({ lockoutAttempts: 5, lockoutDurationMin: 30 }))
    expect(state.user.update).toHaveBeenLastCalledWith({
      where: { id: 'fake-user' },
      data: { failedAttempts: { increment: 1 } },
    })
    expect(state.publish).not.toHaveBeenCalled()

    // The failure that makes this address refused for the account is announced; no lock is stored.
    state.recordFailure.mockResolvedValue({ attempts: 5, blockedUntil: new Date(Date.now() + 30 * 60_000) })
    expect((await badPassword(app)).status).toBe(401)
    expect(state.user.update).toHaveBeenLastCalledWith({
      where: { id: 'fake-user' },
      data: { failedAttempts: { increment: 1 } },
    })
    expect(state.publish).toHaveBeenCalledWith(
      'auth.lockout',
      expect.objectContaining({ userId: 'fake-user', attempts: 5, ipAddress: '203.0.113.7', lockedUntil: expect.any(String) }),
    )
  })

  it('refuse an administrator-locked account even with the right password, at the cost of a real check', async () => {
    const app = await application(false)
    state.verifyPassword.mockResolvedValue(true)
    state.user.findFirst.mockResolvedValue({
      ...account,
      lockedUntil: new Date(Date.now() + 60_000),
    })
    expect((await badPassword(app)).status).toBe(401)
    // The password is verified anyway, so a locked account answers as slowly as a usable one.
    expect(state.verifyPassword).toHaveBeenCalledTimes(1)
    expect(state.user.update).not.toHaveBeenCalled()
  })

  it('refuse an address that failed too often for the account, even with the right password', async () => {
    const app = await application(false)
    state.verifyPassword.mockResolvedValue(true)
    state.throttle = { blocked: true, delayMs: 0 }
    const response = await badPassword(app)
    expect(response.status).toBe(401)
    expect(await response.json()).toMatchObject({ error: 'INVALID_CREDENTIALS' })
    // Verified anyway (same cost), not counted again, and the account is left alone.
    expect(state.verifyPassword).toHaveBeenCalledTimes(1)
    expect(state.recordFailure).not.toHaveBeenCalled()
    expect(state.user.update).not.toHaveBeenCalled()
    expect(state.audit).toHaveBeenCalledWith(expect.objectContaining({ eventType: 'auth.login.failed', detail: { reason: 'too_many_failures' } }))
  })

  it('count with the stored policy, not the rate-limit settings', async () => {
    const app = await application(false)
    state.passwordPolicy.findFirst.mockResolvedValue({ ...storedPolicy, lockoutAttempts: 3, lockoutDurationMin: 45 })
    await badPassword(app)
    expect(state.recordFailure).toHaveBeenLastCalledWith('fake-user', '203.0.113.7', expect.objectContaining({ lockoutAttempts: 3, lockoutDurationMin: 45 }))
  })

  it('throttle the sixth sign-in attempt', async () => {
    const app = await application(false)
    for (let index = 1; index <= 5; index++)
      expect((await badPassword(app)).status).toBe(401)
    expect((await badPassword(app)).status).toBe(429)
  })
})

describe('sign-in timing', () => {
  it('spends a password verification on unknown, disabled and locked accounts alike', async () => {
    const app = await application(false)
    state.user.findFirst.mockResolvedValue(null)
    expect((await badPassword(app)).status).toBe(401)
    expect(state.dummyVerify).toHaveBeenCalledTimes(1)
    expect(state.verifyPassword).not.toHaveBeenCalled()

    state.user.findFirst.mockResolvedValue({ ...account, active: false })
    expect((await badPassword(app)).status).toBe(401)
    state.user.findFirst.mockResolvedValue({ ...account, lockedUntil: new Date(Date.now() + 60_000) })
    expect((await badPassword(app)).status).toBe(401)
    expect(state.verifyPassword).toHaveBeenCalledTimes(2)
  })
})

describe('failed passwords when relaxed', () => {
  it('leave the account untouched and still audit each failure', async () => {
    const app = await application(true)
    state.user.findFirst.mockResolvedValue({ ...account, failedAttempts: 4 })
    expect((await badPassword(app)).status).toBe(401)
    expect(state.user.update).not.toHaveBeenCalled()
    expect(state.publish).not.toHaveBeenCalled()
    expect(state.audit).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'auth.login.failed',
        detail: expect.objectContaining({ authLimitsRelaxed: true }),
      }),
    )
  })

  it('still reject the wrong password far beyond the default limit', async () => {
    const app = await application(true)
    for (let index = 1; index <= 25; index++)
      expect((await badPassword(app)).status).toBe(401)
    expect(state.verifyPassword).toHaveBeenCalledTimes(25)
    expect(state.user.update).not.toHaveBeenCalled()
  })

  it('throttle only beyond the relaxed ceiling', async () => {
    const app = await application(true)
    state.redisCount = 9_999
    expect((await badPassword(app)).status).toBe(401)
    expect((await badPassword(app)).status).toBe(429)
  })

  it('look past a failure lock but enforce an administrator lock', async () => {
    const app = await application(true)
    state.user.findFirst.mockResolvedValue({
      ...account,
      lockedUntil: new Date(Date.now() + 60_000),
    })
    await badPassword(app)
    // Past the lock, the wrong password is judged (and audited) as such.
    expect(state.audit).toHaveBeenCalledWith(expect.objectContaining({ eventType: 'auth.login.failed', detail: expect.objectContaining({ reason: 'invalid_password' }) }))
    state.audit.mockClear()

    state.user.findFirst.mockResolvedValue({
      ...account,
      lockedUntil: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000),
    })
    state.verifyPassword.mockResolvedValue(true)
    expect((await badPassword(app)).status).toBe(401)
    expect(state.audit).not.toHaveBeenCalledWith(expect.objectContaining({ eventType: 'auth.login' }))
  })
})

describe('second-factor attempts', () => {
  it('count and throttle by default, and never lock the account', async () => {
    const app = await application(false)
    state.user.findUnique.mockResolvedValue({ ...account, failedAttempts: 4 })
    expect((await badCode(app)).status).toBe(401)
    expect(state.recordFailure).toHaveBeenLastCalledWith('fake-user', '203.0.113.7', expect.objectContaining({ lockoutAttempts: 5 }))
    expect(state.user.update).toHaveBeenLastCalledWith({
      where: { id: 'fake-user' },
      data: { failedAttempts: { increment: 1 } },
    })
    state.redisCount = 5
    expect((await badCode(app)).status).toBe(429)
  })

  it('refuse an address that failed too often for the account', async () => {
    const app = await application(false)
    state.throttle = { blocked: true, delayMs: 0 }
    expect((await badCode(app)).status).toBe(401)
    expect(state.recordFailure).not.toHaveBeenCalled()
    expect(state.user.update).not.toHaveBeenCalled()
  })

  it('neither count nor throttle at the default limit when relaxed', async () => {
    const app = await application(true)
    state.user.findUnique.mockResolvedValue({ ...account, failedAttempts: 4 })
    state.redisCount = 5
    expect((await badCode(app)).status).toBe(401)
    expect(state.user.update).not.toHaveBeenCalled()
  })

  it('apply to step-up as well', async () => {
    const strict = await application(false)
    state.redisCount = 5
    expect(
      (await post(strict, '/auth/step-up', { password: 'obviously-wrong' })).status,
    ).toBe(429)
    const relaxed = await application(true)
    state.redisCount = 5
    expect(
      (await post(relaxed, '/auth/step-up', { password: 'obviously-wrong' })).status,
    ).not.toBe(429)
  })
})

describe('password recovery when relaxed', () => {
  it('keeps its own throttles', async () => {
    const app = await application(true)
    state.redisCount = 5
    expect(
      (await post(app, '/auth/forgot-password', { email: 'alice@example.com' }))
        .status,
    ).toBe(429)
    state.redisCount = 10
    expect(
      (
        await post(app, '/auth/reset-password', {
          token: 'fake-token',
          newPassword: 'obviously-fake-password',
        })
      ).status,
    ).toBe(429)
  })
})

describe('the stored password policy', () => {
  it('is neither rewritten nor reported differently in either mode', async () => {
    for (const relaxed of [false, true]) {
      const app = await application(relaxed)
      await badPassword(app)
      await badCode(app)
      const response = await app.request('/password-policy')
      expect(response.status).toBe(200)
      expect(await response.json()).toMatchObject({
        policy: { lockoutAttempts: 5, lockoutDurationMin: 30 },
      })
    }
    assertPolicyUnwritten()
  })
})
