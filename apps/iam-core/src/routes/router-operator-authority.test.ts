/**
 * Who a request made through the model gateway's console acts as, against the real server.
 *
 * The gateway's own `hive-router` client token carries only that client's permissions, whatever
 * its `x-hive-operator` header says. A console operator who is an Oathweave user acts through a
 * token-exchange token minted for that person, with the gateway recorded as the actor.
 */
import { decodeJwt } from 'jose'
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange'
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token'
const REFRESH = 'urn:ietf:params:oauth:token-type:refresh_token'
const { startRealApp } = await import('../test-support/real-app.js')
const { auditEvents } = await import('../test-support/fake-redis.js')
const { builtinClientPolicies } = await import('../services/client-policies.js')
const harness = await startRealApp()

const SECRET = 'router-fixture-secret-'.padEnd(43, 'r')
const REDIRECT = 'https://gateway.example.com/api/auth/oidc/callback'
const ROUTER_PERMISSIONS = builtinClientPolicies['hive-router']!.permissions
const SUPER_PERMISSIONS = ['iam:users:read', 'iam:users:write', 'iam:users:delete', 'iam:roles:read', 'iam:roles:write', 'iam:audit:read', 'iam:system:sudo']
const ADMIN_PERMISSIONS = ['iam:users:read', 'iam:users:write', 'iam:roles:read', 'iam:roles:write', 'iam:audit:read']

const form = (values: Record<string, string>) => ({
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams(values).toString(),
})
const json = (token: string, body: unknown, headers: Record<string, string> = {}, method = 'POST') => ({
  method,
  headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...headers },
  body: JSON.stringify(body),
})
const operatorHeader = (value: Record<string, unknown>) => ({
  'x-hive-operator': JSON.stringify({ id: 'console-user', sessionId: 'console-session', authenticatedAt: Date.now(), ...value }),
})
const newUser = (username: string, roleIds: string[] = []) => ({
  email: `${username}@example.com`, username, displayName: username, password: 'fixture-Password-1!', roleIds,
})
const errorOf = async (response: Response) => (await response.json()) as { error: string; message?: string; error_description?: string }

let routerToken: string
let roles: Record<string, string>
let rootId: string
let adaId: string

async function roleId(name: string): Promise<string> {
  return (await harness.prisma.role.findUniqueOrThrow({ where: { name } })).id
}

/** The gateway signs a person in with its own client (authorization code), as its console does. */
async function consoleSignIn(username: string): Promise<{ access_token: string; refresh_token: string }> {
  const native = await harness.login(username, `${username}-fixture-password`)
  const authorized = await harness.request('/api/v1/oauth/authorize', json(native.accessToken, {
    clientId: 'hive-router', redirectUri: REDIRECT, responseType: 'code', scope: 'openid', consent: 'approve',
  }))
  const { code } = (await authorized.json()) as { code: string }
  const exchanged = await harness.request('/api/v1/oauth/token', form({
    grant_type: 'authorization_code', client_id: 'hive-router', client_secret: SECRET, code, redirect_uri: REDIRECT,
  }))
  return (await exchanged.json()) as { access_token: string; refresh_token: string }
}

const exchangeFor = (subjectToken: string, subjectType = REFRESH, extra: Record<string, string> = {}) =>
  harness.request('/api/v1/oauth/token', form({
    grant_type: EXCHANGE, client_id: 'hive-router', client_secret: SECRET,
    subject_token: subjectToken, subject_token_type: subjectType, audience: 'oathweave', ...extra,
  }))

/** The token the console uses for a signed-in operator. */
async function operatorToken(username: string): Promise<string> {
  const signedIn = await consoleSignIn(username)
  const response = await exchangeFor(signedIn.refresh_token)
  if (response.status !== 200) throw new Error(`exchange failed: ${response.status} ${await response.text()}`)
  return ((await response.json()) as { access_token: string }).access_token
}

beforeAll(async () => {
  // As an installation seeded before this change has it: no token-exchange grant on the record.
  await harness.createClient({
    id: 'hive-router', secret: SECRET, firstParty: true, redirectUris: [REDIRECT],
    grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
  })
  rootId = (await harness.createUser({ username: 'root', password: 'root-fixture-password', roles: [{ name: 'SUPER_ADMIN', permissions: SUPER_PERMISSIONS }] })).id
  adaId = (await harness.createUser({ username: 'ada', password: 'ada-fixture-password', roles: [{ name: 'IAM_ADMIN', permissions: ADMIN_PERMISSIONS }] })).id
  await harness.createUser({ username: 'vic', password: 'vic-fixture-password', roles: [{ name: 'VIEWER', permissions: ['iam:users:read', 'iam:audit:read'] }] })
  await harness.createUser({ username: 'mem', password: 'mem-fixture-password', roles: [{ name: 'MEMORY_READER', permissions: ['memory:read'] }] })
  roles = {
    SUPER_ADMIN: await roleId('SUPER_ADMIN'), IAM_ADMIN: await roleId('IAM_ADMIN'),
    VIEWER: await roleId('VIEWER'), MEMORY_READER: await roleId('MEMORY_READER'),
  }
  const issued = await harness.request('/api/v1/oauth/token', form({
    grant_type: 'client_credentials', client_id: 'hive-router', client_secret: SECRET, scope: ROUTER_PERMISSIONS.join(' '),
  }))
  routerToken = ((await issued.json()) as { access_token: string }).access_token
})

describe('the gateway client token with an operator header it wrote itself', () => {
  const forged = [
    ['an OS-mode operator', operatorHeader({ authMode: 'os' })],
    ['no auth mode', operatorHeader({})],
    ['a SUPER_ADMIN as the Oathweave user behind it', {}],
  ] as const

  it.each(forged)('cannot create a privileged user by naming %s', async (label, header) => {
    const headers = label.startsWith('a SUPER_ADMIN') ? operatorHeader({ authMode: 'iam-oidc', iamSubject: rootId }) : header
    const username = `forged-${forged.findIndex(([name]) => name === label)}`
    const response = await harness.request('/api/v1/users', json(routerToken, newUser(username, [roles['SUPER_ADMIN']!]), headers))
    expect(response.status).toBe(403)
    expect(await errorOf(response)).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    expect(await harness.prisma.user.findUnique({ where: { username } })).toBeNull()
  })

  it('cannot assign roles that grant what the client does not hold', async () => {
    const target = (await harness.createUser({ username: 'target', password: 'target-fixture-password' })).id
    for (const header of [operatorHeader({ authMode: 'os' }), operatorHeader({ authMode: 'iam-oidc', iamSubject: rootId })]) {
      for (const role of ['SUPER_ADMIN', 'MEMORY_READER']) {
        const response = await harness.request(`/api/v1/users/${target}/roles`, json(routerToken, { roleIds: [roles[role]!] }, header))
        expect(response.status).toBe(403)
        expect(await errorOf(response)).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
      }
    }
    expect(await harness.prisma.userRoleAssignment.count({ where: { userId: target } })).toBe(0)
  })

  it('cannot act as another person: a SUPER_ADMIN account stays out of reach', async () => {
    for (const header of [operatorHeader({ authMode: 'os' }), operatorHeader({ authMode: 'iam-oidc', iamSubject: rootId })]) {
      const reset = await harness.request(`/api/v1/users/${rootId}/rotate-password`, json(routerToken, { password: 'forged-Password-1!' }, header))
      expect(reset.status).toBe(403)
      const lock = await harness.request(`/api/v1/users/${rootId}/lock`, json(routerToken, {}, header))
      expect(lock.status).toBe(403)
      const disable = await harness.request(`/api/v1/users/${rootId}`, json(routerToken, { active: false }, header, 'PATCH'))
      expect(disable.status).toBe(403)
    }
    expect(await harness.prisma.user.findUniqueOrThrow({ where: { id: rootId }, select: { active: true, lockedUntil: true } })).toEqual({ active: true, lockedUntil: null })
    await expect(harness.login('root', 'root-fixture-password')).resolves.toMatchObject({ accessToken: expect.any(String) })
  })

  it('can only be narrowed by a header that names an Oathweave user, as an older gateway sends it', async () => {
    const vic = await harness.prisma.user.findUniqueOrThrow({ where: { username: 'vic' } })
    // The client could grant IAM_ADMIN; a viewer at the console of an older gateway could not, and still cannot.
    const narrowed = await harness.request('/api/v1/users', json(routerToken, newUser('by-viewer', [roles['IAM_ADMIN']!]), operatorHeader({ authMode: 'iam-oidc', iamSubject: vic.id })))
    expect(await errorOf(narrowed)).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    expect(await harness.prisma.user.findUnique({ where: { username: 'by-viewer' } })).toBeNull()
    const own = await harness.request('/api/v1/users', json(routerToken, newUser('by-client', [roles['IAM_ADMIN']!]), operatorHeader({ authMode: 'os' })))
    expect(own.status).toBe(201)
  })

  it('still does what the client itself is granted, and the audit trail names the client and its claim', async () => {
    auditEvents.length = 0
    const response = await harness.request('/api/v1/users', json(routerToken, newUser('by-console', [roles['VIEWER']!]), operatorHeader({ authMode: 'os' })))
    expect(response.status).toBe(201)
    const created = auditEvents.find((event) => event.eventType === 'user.created')
    expect(created).toMatchObject({
      actorId: 'hive-router', actorType: 'SERVICE_ACCOUNT', clientId: 'hive-router',
      detail: { operator: { claimedBy: 'hive-router', id: 'console-user', authMode: 'os' } },
    })
    // A write that names no operator is refused: the claim is what the audit trail records.
    expect((await harness.request('/api/v1/users', json(routerToken, newUser('unattributed')))).status).toBe(403)
  })
})

describe('a console operator acting through token exchange', () => {
  it('gets a short-lived token for the person, with the gateway as the actor', async () => {
    const signedIn = await consoleSignIn('ada')
    // The person's sign-in token for the gateway is no key to this API...
    expect((await harness.request('/api/v1/users', { headers: { authorization: `Bearer ${signedIn.access_token}` } })).status).toBe(401)
    // ...the exchanged one is, from either the access or the refresh token.
    for (const [subject, type] of [[signedIn.access_token, ACCESS], [signedIn.refresh_token, REFRESH]] as const) {
      const response = await exchangeFor(subject, type)
      expect(response.status).toBe(200)
      const body = (await response.json()) as { access_token: string; expires_in: number; refresh_token?: string }
      expect(body.refresh_token).toBeUndefined()
      expect(body.expires_in).toBeLessThanOrEqual(300)
      const claims = decodeJwt(body.access_token)
      expect(claims).toMatchObject({ sub: adaId, aud: 'oathweave', act: { sub: 'hive-router' }, clientId: 'hive-router', actorType: 'USER', roles: [] })
      // Narrowed to what she holds: nothing the policy lists beyond her own grants.
      expect([...(claims['permissions'] as string[])].sort()).toEqual([...ADMIN_PERMISSIONS].sort())
      expect((await harness.request('/api/v1/users', { headers: { authorization: `Bearer ${body.access_token}` } })).status).toBe(200)
    }
  })

  it('narrows to the scope the gateway asks for, never beyond the person or the policy', async () => {
    const signedIn = await consoleSignIn('ada')
    const narrowed = await exchangeFor(signedIn.refresh_token, REFRESH, { scope: 'iam:users:read iam:clients:write memory:read' })
    expect(narrowed.status).toBe(200)
    // iam:clients:write is in the policy but she does not hold it; memory:read is not in the policy.
    expect(decodeJwt(((await narrowed.json()) as { access_token: string }).access_token)['permissions']).toEqual(['iam:users:read'])
    expect(await errorOf(await exchangeFor(signedIn.refresh_token, REFRESH, { scope: 'memory:read' }))).toMatchObject({ error: 'invalid_scope' })
  })

  it('lets the person do what their own grants allow, and no more', async () => {
    const token = await operatorToken('ada')
    // Within her grants.
    expect((await harness.request('/api/v1/users', json(token, newUser('by-ada', [roles['VIEWER']!])))).status).toBe(201)
    // Beyond them: SUPER_ADMIN, a permission she does not hold, a SUPER_ADMIN account, a route she has no permission for.
    expect(await errorOf(await harness.request('/api/v1/users', json(token, newUser('ada-super', [roles['SUPER_ADMIN']!]))))).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    expect(await errorOf(await harness.request('/api/v1/users', json(token, newUser('ada-memory', [roles['MEMORY_READER']!]))))).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    expect((await harness.request(`/api/v1/users/${rootId}/rotate-password`, json(token, { password: 'forged-Password-1!' }))).status).toBe(403)
    expect(await errorOf(await harness.request('/api/v1/groups', json(token, { name: 'ada-group' })))).toMatchObject({ error: 'FORBIDDEN' })
    // The header changes nothing for her either.
    const claimed = await harness.request('/api/v1/users', json(token, newUser('ada-claims', [roles['SUPER_ADMIN']!]), operatorHeader({ authMode: 'os' })))
    expect(await errorOf(claimed)).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    for (const username of ['ada-super', 'ada-memory', 'ada-claims']) expect(await harness.prisma.user.findUnique({ where: { username } })).toBeNull()
  })

  it('gives a SUPER_ADMIN the reach of a SUPER_ADMIN, within what the gateway may be delegated', async () => {
    const token = await operatorToken('root')
    const claims = decodeJwt(token)
    // Everything the built-in policy lists: a SUPER_ADMIN can grant themselves any of it.
    expect([...(claims['permissions'] as string[])].sort()).toEqual([...ROUTER_PERMISSIONS].sort())
    expect((await harness.request('/api/v1/users', json(token, newUser('second-root', [roles['SUPER_ADMIN']!])))).status).toBe(201)
    expect((await harness.request('/api/v1/users', json(token, newUser('reader', [roles['MEMORY_READER']!])))).status).toBe(201)
    expect((await harness.request('/api/v1/groups', json(token, { name: 'operators' }))).status).toBe(201)
  })

  it('names the person and the actor in the audit trail', async () => {
    const token = await operatorToken('ada')
    auditEvents.length = 0
    expect((await harness.request('/api/v1/users', json(token, newUser('audited', [roles['VIEWER']!])))).status).toBe(201)
    const expected = { actorId: adaId, actorType: 'USER', clientId: 'hive-router', detail: { act: { sub: 'hive-router' } } }
    expect(auditEvents.find((event) => event.eventType === 'user.created')).toMatchObject(expected)
    expect(auditEvents.find((event) => event.eventType === 'api.request')).toMatchObject({ ...expected, action: 'POST /api/v1/users' })
    // The exchange itself is on record too.
    await operatorToken('ada')
    expect(auditEvents.find((event) => event.eventType === 'oauth.token_exchange_delegated')).toMatchObject({
      actorId: adaId, clientId: 'hive-router', detail: { audience: 'oathweave', act: { sub: 'hive-router' } },
    })
  })

  it('follows the person\'s grants as they are now, and their session', async () => {
    const signedIn = await consoleSignIn('vic')
    const response = await exchangeFor(signedIn.refresh_token)
    const token = ((await response.json()) as { access_token: string }).access_token
    expect(decodeJwt(token)['permissions']).toEqual(['iam:users:read', 'iam:audit:read'])
    // Someone who holds none of the delegable permissions gets no token at all.
    const mem = await consoleSignIn('mem')
    expect(await errorOf(await exchangeFor(mem.refresh_token))).toMatchObject({ error: 'invalid_scope' })
    // Ending the person's session ends the delegated token and what it was minted from.
    await harness.prisma.session.updateMany({ where: { id: String(decodeJwt(token)['sessionId']) }, data: { revokedAt: new Date() } })
    expect((await harness.request('/api/v1/users', { headers: { authorization: `Bearer ${token}` } })).status).toBe(401)
    expect(await errorOf(await exchangeFor(signedIn.refresh_token))).toMatchObject({ error: 'invalid_request' })
  })

  it('checks role changes against the grants the person holds when the request arrives', async () => {
    await harness.createUser({ username: 'temp', password: 'temp-fixture-password', roles: [{ name: 'IAM_ADMIN', permissions: ADMIN_PERMISSIONS }] })
    const token = await operatorToken('temp')
    const temp = await harness.prisma.user.findUniqueOrThrow({ where: { username: 'temp' } })
    await harness.prisma.userRoleAssignment.deleteMany({ where: { userId: temp.id } })
    // The token still carries iam:users:write for a few minutes, but the role is gone.
    const response = await harness.request('/api/v1/users', json(token, newUser('by-temp', [roles['VIEWER']!])))
    expect(await errorOf(response)).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
  })

  it('is for administration only: it cannot act as the person on their own account or sign them in elsewhere', async () => {
    const token = await operatorToken('root')
    const bearer = { authorization: `Bearer ${token}` }
    // Who it is for, and ending the session, are allowed.
    expect((await harness.request('/api/v1/auth/me', { headers: bearer })).status).toBe(200)
    for (const [method, path, body] of [
      ['POST', '/api/v1/auth/password', { currentPassword: 'root-fixture-password', newPassword: 'forged-Password-1!' }],
      ['GET', '/api/v1/auth/sessions', undefined],
      ['GET', '/api/v1/auth/mfa/status', undefined],
      ['POST', '/api/v1/auth/mfa/setup', {}],
      ['POST', '/api/v1/auth/mfa/disable', { password: 'root-fixture-password' }],
      ['GET', '/api/v1/mfa/webauthn/options', undefined],
      ['GET', '/api/v1/mfa/webauthn/credentials', undefined],
      ['POST', '/api/v1/tokens/revoke-own', {}],
      ['POST', '/api/v1/enrollments', { agentId: 'fixture-agent' }],
      ['GET', '/api/v1/enrollments/fixture-agent/receipt', undefined],
      ['POST', '/api/v1/oauth/authorize', { clientId: 'hive-router', redirectUri: REDIRECT, responseType: 'code', scope: 'openid', consent: 'approve' }],
    ] as const) {
      const response = await harness.request(path, { method, headers: { ...bearer, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) })
      expect([path, response.status]).toEqual([path, 401])
      expect(await errorOf(response)).toMatchObject({ error: 'INVALID_AUDIENCE' })
    }
    // The enrollment inventory is a read behind a permission, like the other administration reads.
    expect((await harness.request('/api/v1/enrollments/installations', { headers: bearer })).status).toBe(200)
    await expect(harness.login('root', 'root-fixture-password')).resolves.toMatchObject({ accessToken: expect.any(String) })
  })

  it('changes the password policy only after a recent console sign-in, which the server reads from the session', async () => {
    const patch = (token: string, headers: Record<string, string> = {}) =>
      harness.request('/api/v1/password-policy', json(token, { minLength: 12 }, headers, 'PATCH'))
    // Without the permission the person gets nowhere, whatever the header claims.
    expect((await patch(await operatorToken('ada'), operatorHeader({ authMode: 'os' }))).status).toBe(403)
    const token = await operatorToken('root')
    expect((await patch(token)).status).toBe(200)
    // A console sign-in that has gone stale needs a fresh one; a claimed time does not help.
    await harness.prisma.session.update({ where: { id: String(decodeJwt(token)['sessionId']) }, data: { createdAt: new Date(Date.now() - 20 * 60_000) } })
    const stale = await patch(token, operatorHeader({ authMode: 'iam-oidc', iamSubject: rootId }))
    expect(stale.status).toBe(403)
    expect(await errorOf(stale)).toMatchObject({ error: 'STEP_UP_REQUIRED' })
  })

  it('needs the gateway\'s secret, a token issued to the gateway, and an enabled client', async () => {
    const signedIn = await consoleSignIn('ada')
    const wrongSecret = await harness.request('/api/v1/oauth/token', form({
      grant_type: EXCHANGE, client_id: 'hive-router', client_secret: 'wrong-secret-'.padEnd(43, 'w'),
      subject_token: signedIn.refresh_token, subject_token_type: REFRESH, audience: 'oathweave',
    }))
    expect(wrongSecret.status).toBe(401)
    // A person's own sign-in token was not issued to the gateway; its client token is no person.
    const native = await harness.login('ada', 'ada-fixture-password')
    expect(await errorOf(await exchangeFor(native.accessToken, ACCESS))).toMatchObject({ error: 'invalid_request' })
    expect(await errorOf(await exchangeFor(routerToken, ACCESS))).toMatchObject({ error: 'invalid_request' })
    // Only this API is a target of the built-in policy.
    expect(await errorOf(await exchangeFor(signedIn.refresh_token, REFRESH, { audience: 'hivemem' }))).toMatchObject({ error: 'invalid_target' })
    // A client an administrator turned off exchanges nothing.
    await harness.prisma.client.update({ where: { id: 'hive-router' }, data: { active: false } })
    try {
      expect((await exchangeFor(signedIn.refresh_token)).status).toBeGreaterThanOrEqual(400)
    } finally {
      await harness.prisma.client.update({ where: { id: 'hive-router' }, data: { active: true } })
    }
  })
})
