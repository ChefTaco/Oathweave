/** Authorization codes are stored as digests: what the table holds cannot be exchanged. */
import { createHash, randomBytes } from 'node:crypto'
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()

const REDIRECT = 'https://rp.example.com/callback'
const SECRET = 'fixture-rp-secret-'.padEnd(43, 'q')
let user: { accessToken: string }
let userId: string

beforeAll(async () => {
  await harness.createClient({ id: 'fixture-rp', secret: SECRET, grantTypes: ['authorization_code', 'refresh_token'], redirectUris: [REDIRECT] })
  userId = (await harness.createUser({ username: 'grace', password: 'grace-fixture-password' })).id
  user = await harness.login('grace', 'grace-fixture-password')
})

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString('base64url')
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') }
}

async function authorize(challenge: string): Promise<string> {
  const response = await harness.request('/api/v1/oauth/authorize', {
    method: 'POST',
    headers: { authorization: `Bearer ${user.accessToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ clientId: 'fixture-rp', redirectUri: REDIRECT, responseType: 'code', scope: 'openid', state: 'fixture-state', consent: 'approve', codeChallenge: challenge, codeChallengeMethod: 'S256' }),
  })
  expect(response.status).toBe(200)
  const { redirectUri } = (await response.json()) as { redirectUri: string }
  return new URL(redirectUri).searchParams.get('code')!
}

const exchange = (code: string, verifier: string) =>
  harness.request('/api/v1/oauth/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`fixture-rp:${SECRET}`).toString('base64')}` },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier }).toString(),
  })

describe('authorization code storage', () => {
  it('keeps a digest, not the code, and still exchanges the code once', async () => {
    const { verifier, challenge } = pkce()
    const code = await authorize(challenge)
    const rows = await harness.prisma.authorizationCode.findMany({ where: { userId } })
    expect(rows).toHaveLength(1)
    expect(rows[0]!.code).not.toBe(code)
    expect(rows[0]!.code).toBe(`sha256:${createHash('sha256').update(code).digest('hex')}`)
    expect(JSON.stringify(rows)).not.toContain(code)

    const tokens = await exchange(code, verifier)
    expect(tokens.status).toBe(200)
    expect(((await tokens.json()) as { access_token?: string }).access_token).toEqual(expect.any(String))
    expect((await exchange(code, verifier)).status).toBe(400)
  })

  it('does not accept the stored digest as a code', async () => {
    const { verifier, challenge } = pkce()
    await authorize(challenge)
    const stored = (await harness.prisma.authorizationCode.findFirstOrThrow({ where: { userId, usedAt: null } })).code
    const response = await exchange(stored, verifier)
    expect(response.status).toBe(400)
    expect((await harness.prisma.authorizationCode.findFirstOrThrow({ where: { code: stored } })).usedAt).toBeNull()
  })

  it('still exchanges a code an earlier release stored as it was', async () => {
    const { verifier, challenge } = pkce()
    const code = randomBytes(32).toString('base64url')
    await harness.prisma.authorizationCode.create({
      data: { code, clientId: 'fixture-rp', userId, redirectUri: REDIRECT, scope: 'openid', codeChallenge: challenge, expiresAt: new Date(Date.now() + 600_000) },
    })
    expect((await exchange(code, verifier)).status).toBe(200)
  })
})
