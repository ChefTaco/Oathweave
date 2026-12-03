/**
 * The start after a managed client's IAM_TOKEN_EXCHANGE_POLICIES entry is removed, against the real
 * server: the client exchanges nothing from then on, whatever its record held, because nothing
 * about the exchange is stored. managed-client-exchange.test.ts covers the client with its entry.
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
  // Clients somebody registered by hand: a policy entry alone is not enough for them.
  'hand-registered': { subjectAudiences: ['studio'], audiences: { fleet: { permissions: ['fleet:view'], lifetimeSeconds: 120 } } },
  'hand-granted': { subjectAudiences: ['studio'], audiences: { fleet: { permissions: ['fleet:view'], lifetimeSeconds: 120 } } },
}
const CONFIGURATION = {
  JWT_ISSUER: ISSUER,
  IAM_BROWSER_ISSUER: BROWSER_ISSUER,
  // The console's studio client: people's tokens for the studio are issued to it.
  IAM_BROWSER_CLIENT_POLICIES: JSON.stringify({ 'hivexui-studio': { audience: 'studio', permissions: ['studio:use'] } }),
  IAM_MACHINE_CLIENT_POLICIES: JSON.stringify(POLICIES),
  IAM_MACHINE_CLIENT_SECRETS: JSON.stringify({ 'studio-bridge': SECRET, 'plain-service': SECRET }),
  // The entry for studio-bridge is gone; the others stay.
  IAM_TOKEN_EXCHANGE_POLICIES: JSON.stringify({ 'hand-registered': EXCHANGE_POLICIES['hand-registered'], 'hand-granted': EXCHANGE_POLICIES['hand-granted'] }),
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
  // The database as an earlier configuration left it. Both managed clients existed; plain-service
  // stands for a record written by an earlier, unreleased build, which stored the grant.
  await harness.createClient({ id: 'studio-bridge', secret: SECRET, grantTypes: ['client_credentials'] })
  await harness.createClient({ id: 'plain-service', secret: SECRET, grantTypes: ['client_credentials', EXCHANGE] })
  await harness.createClient({ id: 'hand-granted', secret: SECRET, grantTypes: ['client_credentials', EXCHANGE] })
  personId = (await harness.createUser({ username: 'kim', password: 'kim-fixture-password', roles: [{ name: 'fleet-operator', permissions: ['fleet:view', 'fleet:operate'] }] })).id
  subject = await studioToken('kim', personId)
})

describe('the start after the policy entry is removed', () => {
  it('starts, and leaves every managed record a client_credentials-only client', async () => {
    const started = await reconcileConfiguredMachineClients(CONFIGURATION)
    expect(started.map(({ id, active, exchangeGrantRemoved }) => ({ id, active, exchangeGrantRemoved }))).toEqual([
      { id: 'studio-bridge', active: true, exchangeGrantRemoved: undefined },
      { id: 'plain-service', active: true, exchangeGrantRemoved: true },
    ])
    expect(await grantsOf('studio-bridge')).toEqual(['client_credentials'])
    expect(await grantsOf('plain-service')).toEqual(['client_credentials'])
  })

  it('refuses the exchange for the managed client that lost its entry', async () => {
    for (const id of ['studio-bridge', 'plain-service']) {
      const response = await exchange(id, subject)
      expect(response.status).toBe(400)
      expect(await errorOf(response)).toMatchObject({ error: 'unauthorized_client' })
    }
    // Its own tokens are unaffected.
    const own = await harness.request('/api/v1/oauth/token', form({ grant_type: 'client_credentials', client_id: 'studio-bridge', client_secret: SECRET, scope: 'fleet:bridge' }))
    expect(own.status).toBe(200)
  })

  it('leaves a client registered by hand, with its own grant and its policy entry, as it was', async () => {
    expect((await exchange('hand-granted', subject)).status).toBe(200)
    expect(await grantsOf('hand-granted')).toEqual(['client_credentials', EXCHANGE])
  })
})
