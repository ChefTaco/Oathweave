/** Who may give a system login sudo, and which Linux accounts a login may be mapped to. */
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()

let userAdmin: { accessToken: string }
let sudoAdmin: { accessToken: string }
let superAdmin: { accessToken: string }
const people: Record<string, string> = {}

const call = (token: string, path: string, method: string, body?: unknown) =>
  harness.request(path, {
    method,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
const create = (token: string, body: Record<string, unknown>) => call(token, '/api/v1/system-users', 'POST', body)

beforeAll(async () => {
  await harness.createUser({ username: 'root-admin', password: 'root-fixture-password', roles: [{ name: 'SUPER_ADMIN', permissions: ['iam:users:write'] }] })
  await harness.createUser({ username: 'user-admin', password: 'user-admin-fixture-password', roles: [{ name: 'USER_ADMIN', permissions: ['iam:users:write'] }] })
  await harness.createUser({ username: 'sudo-admin', password: 'sudo-admin-fixture-password', roles: [{ name: 'HOST_ADMIN', permissions: ['iam:users:write', 'iam:system:sudo'] }] })
  for (const name of ['alice', 'bob', 'carol', 'dave', 'erin']) people[name] = (await harness.createUser({ username: name, password: `${name}-fixture-password` })).id
  superAdmin = await harness.login('root-admin', 'root-fixture-password')
  userAdmin = await harness.login('user-admin', 'user-admin-fixture-password')
  sudoAdmin = await harness.login('sudo-admin', 'sudo-admin-fixture-password')
})

describe('sudo on a system login', () => {
  it('cannot be turned on by somebody who does not hold iam:system:sudo', async () => {
    const refused = await create(userAdmin.accessToken, { userId: people['alice'], linuxUsername: 'alice', sudoEnabled: true })
    expect(refused.status).toBe(403)
    expect(await refused.json()).toMatchObject({ error: 'PRIVILEGE_ESCALATION' })
    expect(await harness.prisma.systemUser.count({ where: { linuxUsername: 'alice' } })).toBe(0)

    // Without sudo the same caller may create the login, and may not add sudo to it afterwards.
    const created = await create(userAdmin.accessToken, { userId: people['alice'], linuxUsername: 'alice' })
    expect(created.status).toBe(201)
    const { systemUser } = (await created.json()) as { systemUser: { id: string } }
    const patched = await call(userAdmin.accessToken, `/api/v1/system-users/${systemUser.id}`, 'PATCH', { sudoEnabled: true })
    expect(patched.status).toBe(403)
    expect((await harness.prisma.systemUser.findUniqueOrThrow({ where: { id: systemUser.id } })).sudoEnabled).toBe(false)
  })

  it('can be turned on by a holder of the permission and by SUPER_ADMIN', async () => {
    expect((await create(sudoAdmin.accessToken, { userId: people['bob'], linuxUsername: 'bob', sudoEnabled: true })).status).toBe(201)
    const created = await create(superAdmin.accessToken, { userId: people['carol'], linuxUsername: 'carol' })
    const { systemUser } = (await created.json()) as { systemUser: { id: string } }
    expect((await call(superAdmin.accessToken, `/api/v1/system-users/${systemUser.id}`, 'PATCH', { sudoEnabled: true })).status).toBe(200)
    expect((await harness.prisma.systemUser.findUniqueOrThrow({ where: { id: systemUser.id } })).sudoEnabled).toBe(true)
  })

  it('does not stop other changes to a login that already has it, nor turning it off', async () => {
    const login = await harness.prisma.systemUser.create({ data: { userId: people['dave']!, linuxUsername: 'dave', sudoEnabled: true } })
    const path = `/api/v1/system-users/${login.id}`
    expect((await call(userAdmin.accessToken, path, 'PATCH', { sudoEnabled: true, authorizedHosts: ['host-a'] })).status).toBe(200)
    expect((await call(userAdmin.accessToken, path, 'PATCH', { sudoEnabled: false })).status).toBe(200)
    expect((await call(userAdmin.accessToken, path, 'PATCH', { sudoEnabled: true })).status).toBe(403)
  })
})

describe('reserved Linux usernames', () => {
  it('cannot be mapped to a person, by anyone', async () => {
    for (const linuxUsername of ['root', 'daemon', 'www-data', 'nobody', 'systemd-network', 'sshd']) {
      const response = await create(superAdmin.accessToken, { userId: people['erin'], linuxUsername })
      expect(response.status).toBe(400)
    }
    expect(await harness.prisma.systemUser.count({ where: { userId: people['erin']! } })).toBe(0)
    expect((await create(superAdmin.accessToken, { userId: people['erin'], linuxUsername: 'erin' })).status).toBe(201)
  })
})
