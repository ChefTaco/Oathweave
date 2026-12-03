/**
 * Token exchange for a machine client the installation manages, against the real server and the
 * real start-up step. A client listed in IAM_MACHINE_CLIENT_SECRETS holds the token-exchange grant
 * exactly while IAM_TOKEN_EXCHANGE_POLICIES has an entry under its ID; nothing else may exchange
 * without the grant on its record.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { decodeJwt, importPKCS8, SignJWT } from 'jose'
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange'
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token'
const ISSUER = 'https://identity.example.com'
const BROWSER_ISSUER = 'https://console.example.com/api/oathweave'
const SECRET = 'managed-fixture-secret-'.padEnd(43, 'm')
const machine = (audience: string, permissions: string[]) => ({ audience, permissions, lifetimeSeconds: 300, rotationOwner: 'fixture' })
const POLICIES = {
  // A bridge that acts for the person at the studio, as a suite configures it (its tokens are on
  // the browser issuer, which the fleet service verifies people on), and a plain service.
  'studio-bridge': { ...machine('fleet', ['fleet:bridge']), issuer: 'browser' },
  'plain-service': machine('fleet', ['fleet:bridge']),
}
const EXCHANGE_POLICIES = {
  'studio-bridge': { subjectAudiences: ['studio'], audiences: { fleet: { permissions: ['fleet:view', 'fleet:operate', 'fleet:admin'], lifetimeSeconds: 120 } } },
  'hand-registered': { subjectAudiences: ['studio'], audiences: { fleet: { permissions: ['fleet:view'], lifetimeSeconds: 120 } } },
}
const CONFIGURATION = {
  JWT_ISSUER: ISSUER,
  IAM_BROWSER_ISSUER: BROWSER_ISSUER,
  // The console's studio client: people's tokens for the studio are issued to it.
  IAM_BROWSER_CLIENT_POLICIES: JSON.stringify({ 'hivexui-studio': { audience: 'studio', permissions: ['studio:use'] } }),
  IAM_MACHINE_CLIENT_POLICIES: JSON.stringify(POLICIES),
  IAM_MACHINE_CLIENT_SECRETS: JSON.stringify({ 'studio-bridge': SECRET, 'plain-service': SECRET }),
  IAM_TOKEN_EXCHANGE_POLICIES: JSON.stringify(EXCHANGE_POLICIES),
}

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp(CONFIGURATION)
const { reconcileConfiguredMachineClients } = await import('../services/machine-client-store.js')

const form = (values: Record<string, string>) => ({
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams(values).toString(),
})
const exchange = (clientId: string, subjectToken: string, extra: Record<string, string> = {}) =>
  harness.request('/api/v1/oauth/token', form({
    grant_type: EXCHANGE, client_id: clientId, client_secret: SECRET,
    subject_token: subjectToken, subject_token_type: ACCESS, audience: 'fleet', ...extra,
  }))
const errorOf = async (response: Response) => (await response.json()) as { error: string; error_description?: string; message?: string }
const grantsOf = async (id: string) => JSON.parse((await harness.prisma.client.findUniqueOrThrow({ where: { id } })).grantTypes) as string[]

let personId: string
let subject: string

/** The person's token for the studio: what the bridge receives with a request made at the studio. */
async function studioToken(username: string, userId: string): Promise<string> {
  const session = await harness.login(username, `${username}-fixture-password`)
  const key = await importPKCS8(readFileSync(join(harness.directory, 'private.pem'), 'utf8'), 'RS256')
  const native = decodeJwt(session.accessToken)
  return new SignJWT({ actorType: 'USER', roles: native['roles'], permissions: ['studio:use'], sessionId: session.sessionId, clientId: 'hivexui-studio' })
    .setProtectedHeader({ alg: 'RS256', kid: JSON.parse(Buffer.from(session.accessToken.split('.')[0]!, 'base64url').toString('utf8')).kid as string })
    .setSubject(userId).setIssuer(BROWSER_ISSUER).setAudience('studio').setIssuedAt().setExpirationTime('5m').setJti(`studio-${username}`).sign(key)
}

beforeAll(async () => {
  // The start-up step, as `start` runs it before serving.
  const started = await reconcileConfiguredMachineClients(CONFIGURATION)
  expect(started).toEqual([
    { id: 'studio-bridge', outcome: 'created', active: true, tokenExchange: 'granted' },
    { id: 'plain-service', outcome: 'created', active: true },
  ])
  await harness.createClient({ id: 'hand-registered', secret: SECRET, grantTypes: ['client_credentials'] })
  personId = (await harness.createUser({ username: 'kim', password: 'kim-fixture-password', roles: [{ name: 'fleet-operator', permissions: ['fleet:view', 'fleet:operate'] }] })).id
  subject = await studioToken('kim', personId)
})

describe('a managed machine client with a token-exchange policy', () => {
  it('holds both grants on its record and nothing else', async () => {
    expect(await grantsOf('studio-bridge')).toEqual(['client_credentials', EXCHANGE])
    expect(await harness.prisma.client.findUniqueOrThrow({ where: { id: 'studio-bridge' } })).toMatchObject({ clientType: 'confidential', redirectUris: '[]', active: true })
  })

  it('exchanges the person\'s token for one the policy allows, with itself as the actor', async () => {
    const response = await exchange('studio-bridge', subject)
    expect(response.status).toBe(200)
    const body = (await response.json()) as { access_token: string; expires_in: number; scope: string; refresh_token?: string }
    expect(body.refresh_token).toBeUndefined()
    expect(body.expires_in).toBeLessThanOrEqual(120)
    // fleet:admin is in the policy, but the person does not hold it: the policy is a ceiling.
    expect(decodeJwt(body.access_token)).toMatchObject({
      sub: personId, aud: 'fleet', iss: BROWSER_ISSUER, clientId: 'studio-bridge', act: { sub: 'studio-bridge' }, permissions: ['fleet:view', 'fleet:operate'], roles: [],
    })
    // The server stands behind the token it minted.
    const introspected = await harness.request('/api/v1/oauth/introspect', form({ client_id: 'studio-bridge', client_secret: SECRET, token: body.access_token }))
    expect(await introspected.json()).toMatchObject({ active: true, aud: 'fleet', act: { sub: 'studio-bridge' } })
    expect(await errorOf(await exchange('studio-bridge', subject, { audience: 'elsewhere' }))).toMatchObject({ error: 'invalid_target' })
    expect(await errorOf(await exchange('studio-bridge', subject, { scope: 'fleet:admin' }))).toMatchObject({ error: 'invalid_scope' })
  })

  it('still receives its own client_credentials tokens, with its machine policy and nothing from the exchange policy', async () => {
    const response = await harness.request('/api/v1/oauth/token', form({ grant_type: 'client_credentials', client_id: 'studio-bridge', client_secret: SECRET, scope: 'fleet:bridge fleet:admin' }))
    expect(response.status).toBe(200)
    expect(decodeJwt(((await response.json()) as { access_token: string }).access_token)).toMatchObject({ sub: 'studio-bridge', aud: 'fleet', iss: BROWSER_ISSUER, permissions: ['fleet:bridge'] })
  })

  it('is reserved for SUPER_ADMIN like every client that mints tokens for other people', async () => {
    // Holds what the client's own tokens carry, so only the token-exchange rule can refuse.
    await harness.createUser({ username: 'ada', password: 'ada-fixture-password', roles: [{ name: 'client-admin', permissions: ['iam:clients:read', 'iam:clients:write', 'fleet:bridge'] }] })
    const admin = (await harness.login('ada', 'ada-fixture-password')).accessToken
    const patch = (id: string, body: unknown) => harness.request(`/api/v1/clients/${id}`, {
      method: 'PATCH', headers: { authorization: `Bearer ${admin}`, 'content-type': 'application/json' }, body: JSON.stringify(body),
    })
    expect((await patch('plain-service', { description: 'A plain machine client' })).status).toBe(200)
    for (const refused of [
      await patch('studio-bridge', { description: 'Changed' }),
      await patch('studio-bridge', { active: false }),
      await harness.request('/api/v1/clients/studio-bridge/rotate-secret', { method: 'POST', headers: { authorization: `Bearer ${admin}`, 'content-type': 'application/json' }, body: '{}' }),
      await harness.request('/api/v1/clients/studio-bridge', { method: 'DELETE', headers: { authorization: `Bearer ${admin}` } }),
      // Nor may she hand the grant to the plain client herself.
      await patch('plain-service', { grantTypes: ['client_credentials', EXCHANGE] }),
    ]) {
      expect(refused.status).toBe(403)
      expect(await errorOf(refused)).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    }
    expect(await grantsOf('plain-service')).toEqual(['client_credentials'])
  })
})

describe('what stays refused', () => {
  it('a managed client without a policy entry exchanges nothing', async () => {
    expect(await grantsOf('plain-service')).toEqual(['client_credentials'])
    const response = await exchange('plain-service', subject)
    expect(response.status).toBe(400)
    expect(await errorOf(response)).toMatchObject({ error: 'unauthorized_client' })
  })

  it('a client registered by hand needs the grant on its own record, policy entry or not', async () => {
    expect(await errorOf(await exchange('hand-registered', subject))).toMatchObject({ error: 'unauthorized_client' })
    // The start-up step manages only what IAM_MACHINE_CLIENT_SECRETS lists.
    await reconcileConfiguredMachineClients(CONFIGURATION)
    expect(await grantsOf('hand-registered')).toEqual(['client_credentials'])
    expect(await errorOf(await exchange('hand-registered', subject))).toMatchObject({ error: 'unauthorized_client' })
  })

  it('the wrong secret, a token not addressed to the client, and a deactivated client', async () => {
    const wrong = await harness.request('/api/v1/oauth/token', form({
      grant_type: EXCHANGE, client_id: 'studio-bridge', client_secret: 'wrong-secret-'.padEnd(43, 'w'), subject_token: subject, subject_token_type: ACCESS, audience: 'fleet',
    }))
    expect(wrong.status).toBe(401)
    // The person's own sign-in token is addressed to no audience the policy accepts.
    const native = await harness.login('kim', 'kim-fixture-password')
    expect(await errorOf(await exchange('studio-bridge', native.accessToken))).toMatchObject({ error: 'invalid_request' })
    await harness.prisma.client.update({ where: { id: 'studio-bridge' }, data: { active: false } })
    try {
      expect((await exchange('studio-bridge', subject)).status).toBeGreaterThanOrEqual(400)
      // A deactivation survives the start-up step, and so does the configured grant.
      expect(await reconcileConfiguredMachineClients(CONFIGURATION)).toContainEqual({ id: 'studio-bridge', outcome: 'unchanged', active: false })
      expect((await exchange('studio-bridge', subject)).status).toBeGreaterThanOrEqual(400)
    } finally {
      await harness.prisma.client.update({ where: { id: 'studio-bridge' }, data: { active: true } })
    }
    expect((await exchange('studio-bridge', subject)).status).toBe(200)
  })
})

describe('when the configuration changes', () => {
  it('a start with the pair in place does not fail and changes nothing', async () => {
    expect(await reconcileConfiguredMachineClients(CONFIGURATION)).toEqual([
      { id: 'studio-bridge', outcome: 'unchanged', active: true },
      { id: 'plain-service', outcome: 'unchanged', active: true },
    ])
  })

  it('a start after the policy entry is removed takes the grant away, and the client exchanges nothing', async () => {
    const withoutPolicy = { ...CONFIGURATION, IAM_TOKEN_EXCHANGE_POLICIES: JSON.stringify({ 'hand-registered': EXCHANGE_POLICIES['hand-registered'] }) }
    expect(await reconcileConfiguredMachineClients(withoutPolicy)).toContainEqual({ id: 'studio-bridge', outcome: 'unchanged', active: true, tokenExchange: 'withdrawn' })
    expect(await grantsOf('studio-bridge')).toEqual(['client_credentials'])
    // This server still has the policy it started with; the record alone now refuses the exchange.
    expect(await errorOf(await exchange('studio-bridge', subject))).toMatchObject({ error: 'unauthorized_client' })
    // And with no policies at all.
    const { IAM_TOKEN_EXCHANGE_POLICIES: _removed, ...none } = CONFIGURATION
    expect(await reconcileConfiguredMachineClients(none)).toContainEqual({ id: 'studio-bridge', outcome: 'unchanged', active: true })
  })

  it('a start after the policy entry comes back gives the grant again', async () => {
    expect(await reconcileConfiguredMachineClients(CONFIGURATION)).toContainEqual({ id: 'studio-bridge', outcome: 'unchanged', active: true, tokenExchange: 'granted' })
    expect((await exchange('studio-bridge', subject)).status).toBe(200)
  })

  it('a managed client that was given any other grant or a redirect URI stops the start, as before', async () => {
    for (const data of [
      { grantTypes: JSON.stringify(['client_credentials', EXCHANGE, 'refresh_token']) },
      { grantTypes: JSON.stringify(['client_credentials', 'authorization_code']) },
      { redirectUris: JSON.stringify(['https://client.example.com/callback']) },
    ]) {
      const before = await harness.prisma.client.findUniqueOrThrow({ where: { id: 'studio-bridge' }, select: { grantTypes: true, redirectUris: true } })
      await harness.prisma.client.update({ where: { id: 'studio-bridge' }, data })
      try {
        await expect(reconcileConfiguredMachineClients(CONFIGURATION)).rejects.toThrow(/studio-bridge.*will not be managed/u)
      } finally {
        await harness.prisma.client.update({ where: { id: 'studio-bridge' }, data: before })
      }
    }
  })
})
