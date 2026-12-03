/**
 * Failed sign-ins against the real routes: they refuse only the address that failed, for the
 * account it failed on, and never the account's owner signing in from somewhere else.
 */
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { Secret, TOTP } from 'otpauth'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const { softPasskey } = await import('../test-support/soft-authenticator.js')
const { resetFakeRedis } = await import('../test-support/fake-redis.js')
const RP = { rpId: 'identity.example.com', origin: 'https://identity.example.com' }
const harness = await startRealApp({ WEBAUTHN_RP_ID: RP.rpId, WEBAUTHN_RP_ORIGIN: RP.origin })

const OWNER = '198.51.100.20'
const STRANGER = '203.0.113.50'
const PASSWORD = 'owner-fixture-password'
const TOTP_SEED = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
const LOCKOUT_ATTEMPTS = 3

const post = (address: string, path: string, body: unknown, headers: Record<string, string> = {}) =>
  harness.requestFrom(address, path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) })
const signIn = (address: string, username: string, password: string) => post(address, '/api/v1/auth/login', { username, password })
async function failTimes(address: string, username: string, times: number): Promise<void> {
  for (let index = 0; index < times; index++) expect((await signIn(address, username, 'wrong-fixture-password')).status).toBe(401)
}

const passkey = softPasskey()
let owner: { id: string }

beforeAll(async () => {
  owner = await harness.createUser({ username: 'owner', password: PASSWORD })
  await harness.createUser({ username: 'root', password: 'root-fixture-password', roles: [{ name: 'SUPER_ADMIN', permissions: ['iam:users:read', 'iam:users:write'] }] })
  await harness.createUser({ username: 'second-factor', password: PASSWORD })
  await harness.prisma.user.update({
    where: { username: 'second-factor' },
    data: { mfaEnabled: true, mfaSecret: TOTP_SEED, mfaVerifiedAt: new Date() },
  })
  const keyed = await harness.createUser({ username: 'keyed', password: PASSWORD })
  await harness.prisma.webAuthnCredential.create({
    data: { id: 'fixture-passkey', userId: keyed.id, credentialId: passkey.credentialId, publicKey: passkey.publicKey, counter: 0, deviceType: 'multiDevice', backedUp: true, transports: '["internal"]', friendlyName: 'Phone' },
  })
  await harness.prisma.user.update({ where: { id: keyed.id }, data: { mfaEnabled: true } })
  // The stored policy an administrator edits decides how many failures refuse an address.
  await harness.prisma.passwordPolicy.create({ data: { name: 'Default Policy', isDefault: true, lockoutAttempts: LOCKOUT_ATTEMPTS, lockoutDurationMin: 15 } })
})

beforeEach(async () => {
  resetFakeRedis()
  await harness.prisma.user.updateMany({ data: { failedAttempts: 0, lockedUntil: null } })
})

describe('wrong passwords from one address', () => {
  it('never lock the account for its owner, who signs in from another address', async () => {
    await failTimes(STRANGER, 'owner', LOCKOUT_ATTEMPTS + 2)
    const response = await signIn(OWNER, 'owner', PASSWORD)
    expect(response.status).toBe(200)
    // No lock is written to the account at all: only an administrator sets one.
    expect((await harness.prisma.user.findUniqueOrThrow({ where: { id: owner.id } })).lockedUntil).toBeNull()
  }, 20_000)

  it('refuse that address for that account, even with the right password, and no other account', async () => {
    await failTimes(STRANGER, 'owner', LOCKOUT_ATTEMPTS)
    expect((await signIn(STRANGER, 'owner', PASSWORD)).status).toBe(401)
    // The same address may still sign in to another account.
    expect((await signIn(STRANGER, 'root', 'root-fixture-password')).status).toBe(200)
  })

  it('are forgotten by a correct sign-in from the same address', async () => {
    for (let round = 0; round < 3; round++) {
      await failTimes(OWNER, 'owner', LOCKOUT_ATTEMPTS - 1)
      expect((await signIn(OWNER, 'owner', PASSWORD)).status).toBe(200)
    }
    expect((await harness.prisma.user.findUniqueOrThrow({ where: { id: owner.id } })).failedAttempts).toBe(0)
  })

  it('count one IPv6 /64 network as one address', async () => {
    for (let index = 0; index < LOCKOUT_ATTEMPTS; index++)
      expect((await signIn(`2001:db8:1:2::${index + 1}`, 'owner', 'wrong-fixture-password')).status).toBe(401)
    expect((await signIn('2001:db8:1:2:ffff::1', 'owner', PASSWORD)).status).toBe(401)
    expect((await signIn('2001:db8:1:3::1', 'owner', PASSWORD)).status).toBe(200)
  })

  it('slow the account\'s next password sign-in by a bounded delay instead of refusing it', async () => {
    await failTimes(STRANGER, 'owner', LOCKOUT_ATTEMPTS)
    const started = Date.now()
    expect((await signIn(OWNER, 'owner', PASSWORD)).status).toBe(200)
    const elapsed = Date.now() - started
    expect(elapsed).toBeGreaterThanOrEqual(450)
    expect(elapsed).toBeLessThan(3000 + 2000)
  })

  it('leave a passkey sign-in working', async () => {
    await failTimes(STRANGER, 'keyed', LOCKOUT_ATTEMPTS)
    await failTimes(OWNER, 'keyed', LOCKOUT_ATTEMPTS)
    const options = await post(OWNER, '/api/v1/mfa/webauthn/passwordless/options', {})
    const { ceremonyId, data } = (await options.json()) as { ceremonyId: string; data: { challenge: string } }
    const response = await post(OWNER, '/api/v1/mfa/webauthn/passwordless/authenticate', { ceremonyId, response: passkey.assert({ ...RP, challenge: data.challenge, counter: 1 }) })
    expect(response.status).toBe(200)
  })

  it('are cleared for every address by an administrator\'s unlock', async () => {
    await failTimes(STRANGER, 'owner', LOCKOUT_ATTEMPTS)
    expect((await signIn(STRANGER, 'owner', PASSWORD)).status).toBe(401)
    const { accessToken } = await harness.login('root', 'root-fixture-password')
    const unlock = await harness.request(`/api/v1/users/${owner.id}/unlock`, { method: 'POST', headers: { authorization: `Bearer ${accessToken}` } })
    expect(unlock.status).toBe(200)
    expect((await signIn(STRANGER, 'owner', PASSWORD)).status).toBe(200)
  })
})

describe('an administrator\'s lock', () => {
  it('still refuses the right password from every address', async () => {
    const { accessToken } = await harness.login('root', 'root-fixture-password')
    const lock = await harness.request(`/api/v1/users/${owner.id}/lock`, { method: 'POST', headers: { authorization: `Bearer ${accessToken}` } })
    expect(lock.status).toBe(200)
    expect((await signIn(OWNER, 'owner', PASSWORD)).status).toBe(401)
    expect((await signIn(STRANGER, 'owner', PASSWORD)).status).toBe(401)
  })
})

describe('wrong second-factor codes from one address', () => {
  const totp = new TOTP({ algorithm: 'SHA1', digits: 6, period: 30, secret: Secret.fromBase32(TOTP_SEED) })
  async function challenge(address: string): Promise<string> {
    const response = await signIn(address, 'second-factor', PASSWORD)
    expect(response.status).toBe(200)
    return ((await response.json()) as { mfaToken: string }).mfaToken
  }

  it('refuse that address and leave the challenge working from another', async () => {
    // Somebody who knows the password guesses codes: the challenges are all issued first.
    const challenges: string[] = []
    for (let index = 0; index <= LOCKOUT_ATTEMPTS; index++) challenges.push(await challenge(STRANGER))
    for (let index = 0; index < LOCKOUT_ATTEMPTS; index++) {
      const response = await post(STRANGER, '/api/v1/auth/mfa/challenge', { mfaToken: challenges[index], code: '000000' })
      expect(response.status).toBe(401)
    }
    // Refused from the address that guessed, even with a valid code, and for the password step too.
    const refused = await post(STRANGER, '/api/v1/auth/mfa/challenge', { mfaToken: challenges[LOCKOUT_ATTEMPTS], code: totp.generate() })
    expect(refused.status).toBe(401)
    expect((await signIn(STRANGER, 'second-factor', PASSWORD)).status).toBe(401)
    const accepted = await post(OWNER, '/api/v1/auth/mfa/challenge', { mfaToken: await challenge(OWNER), code: totp.generate() })
    expect(accepted.status).toBe(200)
  }, 20_000)
})
