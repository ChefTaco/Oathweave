/**
 * IAM_LEGACY_ROUTER_OPERATOR_HEADER=true, against the real server: the deprecated rule that the
 * gateway's `x-hive-operator` header decides who acts, kept for one release so a gateway that
 * predates operator token exchange keeps working. router-operator-authority.test.ts covers the
 * default, where the header grants nothing.
 */
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp({ IAM_LEGACY_ROUTER_OPERATOR_HEADER: 'true' })

const SECRET = 'router-fixture-secret-'.padEnd(43, 'r')
const request = (token: string, body: unknown, operator?: Record<string, unknown>) => harness.request('/api/v1/users', {
  method: 'POST',
  headers: {
    authorization: `Bearer ${token}`, 'content-type': 'application/json',
    ...(operator ? { 'x-hive-operator': JSON.stringify({ id: 'console-user', sessionId: 'console-session', authenticatedAt: Date.now(), ...operator }) } : {}),
  },
  body: JSON.stringify(body),
})
const newUser = (username: string, roleIds: string[]) => ({ email: `${username}@example.com`, username, displayName: username, password: 'fixture-Password-1!', roleIds })

let routerToken: string
let superRole: string
let viewerId: string

beforeAll(async () => {
  await harness.createClient({ id: 'hive-router', secret: SECRET, firstParty: true, grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'] })
  await harness.createUser({ username: 'root', password: 'root-fixture-password', roles: [{ name: 'SUPER_ADMIN', permissions: ['iam:users:write'] }] })
  viewerId = (await harness.createUser({ username: 'vic', password: 'vic-fixture-password', roles: [{ name: 'VIEWER', permissions: ['iam:users:read'] }] })).id
  superRole = (await harness.prisma.role.findUniqueOrThrow({ where: { name: 'SUPER_ADMIN' } })).id
  const issued = await harness.request('/api/v1/oauth/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'hive-router', client_secret: SECRET, scope: 'iam:users:read iam:users:write' }).toString(),
  })
  routerToken = ((await issued.json()) as { access_token: string }).access_token
})

describe('the deprecated operator-header rule', () => {
  it('lets an OS-mode operator header act without restriction', async () => {
    expect((await request(routerToken, newUser('legacy-root', [superRole]), { authMode: 'os' })).status).toBe(201)
  })

  it('checks the Oathweave user the header names in iam-oidc mode', async () => {
    const response = await request(routerToken, newUser('legacy-viewer', [superRole]), { authMode: 'iam-oidc', iamSubject: viewerId })
    expect(response.status).toBe(403)
    expect(await response.json()).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
  })

  it('still refuses a write that names no operator', async () => {
    expect((await request(routerToken, newUser('legacy-unattributed', []))).status).toBe(403)
  })
})
