/** Only an access token authenticates a request: other tokens the same key signs do not. */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createPrivateKey } from 'node:crypto'
import { SignJWT } from 'jose'
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()
const signingKey = createPrivateKey(readFileSync(join(harness.directory, 'private.pem')))

let userId: string
const me = (token: string) => harness.request('/api/v1/auth/me', { headers: { authorization: `Bearer ${token}` } })

/** A token signed with the server's own key, as only the server can; `alg` and claims vary. */
function signed(claims: Record<string, unknown>, alg = 'RS256'): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg })
    .setSubject(userId)
    .setIssuer('https://identity.example.com')
    .setIssuedAt()
    .setExpirationTime('5m')
    .setJti('fixture-jti')
    .sign(signingKey)
}
const accessClaims = { actorType: 'USER', roles: [], permissions: [] }

beforeAll(async () => {
  userId = (await harness.createUser({ username: 'owner', password: 'owner-fixture-password' })).id
})

describe('access-token verification', () => {
  it('accepts an access token', async () => {
    expect((await me(await signed(accessClaims))).status).toBe(200)
    expect((await me((await harness.login('owner', 'owner-fixture-password')).accessToken)).status).toBe(200)
  })

  it('refuses a token that states a purpose, even with access claims in it', async () => {
    for (const purpose of ['mfa_challenge', 'browser_sso', 'authorize_login']) {
      const response = await me(await signed({ ...accessClaims, purpose }))
      expect(response.status).toBe(401)
      expect(await response.json()).toMatchObject({ error: 'INVALID_TOKEN' })
    }
  })

  it('refuses any signature algorithm but RS256', async () => {
    expect((await me(await signed(accessClaims, 'PS256'))).status).toBe(401)
    expect((await me(await signed(accessClaims, 'RS512'))).status).toBe(401)
  })
})
