/**
 * User replies carry an allowlist of columns, against the real routes and a migrated SQLite
 * database: no reply may hand out credential material, whatever the caller's role.
 */
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()

const TOTP_SEED = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
const BACKUP_CODES = JSON.stringify(['$argon2id$fixture-backup-code-hash'])
const PRIVATE_COLUMNS = ['passwordHash', 'mfaSecret', 'mfaBackupCodes', 'allowedIps', 'lastLoginIp']

const bearer = (token: string) => ({ authorization: `Bearer ${token}` })
const json = (token: string, body: unknown, method = 'POST') => ({
  method,
  headers: { ...bearer(token), 'content-type': 'application/json' },
  body: JSON.stringify(body),
})

let admin: { accessToken: string }
let viewer: { accessToken: string }
let target: { id: string }

function expectNoPrivateColumns(text: string) {
  const { user } = JSON.parse(text) as { user: Record<string, unknown> }
  for (const column of PRIVATE_COLUMNS) expect(user).not.toHaveProperty(column)
  expect(text).not.toContain(TOTP_SEED)
  expect(text).not.toContain('fixture-backup-code-hash')
  expect(text).not.toContain('$argon2')
  return user
}

beforeAll(async () => {
  await harness.createUser({ username: 'root', password: 'root-fixture-password', roles: [{ name: 'SUPER_ADMIN', permissions: ['iam:users:read', 'iam:users:write'] }] })
  await harness.createUser({ username: 'viewer', password: 'viewer-fixture-password', roles: [{ name: 'VIEWER', permissions: ['iam:users:read'] }] })
  target = await harness.createUser({ username: 'enrolled', password: 'enrolled-fixture-password' })
  await harness.prisma.user.update({
    where: { id: target.id },
    data: {
      mfaEnabled: true,
      mfaSecret: TOTP_SEED,
      mfaBackupCodes: BACKUP_CODES,
      mfaVerifiedAt: new Date(),
      allowedIps: JSON.stringify(['203.0.113.7']),
      lastLoginIp: '203.0.113.7',
    },
  })
  admin = await harness.login('root', 'root-fixture-password')
  viewer = await harness.login('viewer', 'viewer-fixture-password')
})

describe('user replies', () => {
  it('never give a reader another account\'s second factor', async () => {
    for (const caller of [viewer, admin]) {
      const response = await harness.request(`/api/v1/users/${target.id}`, { headers: bearer(caller.accessToken) })
      expect(response.status).toBe(200)
      const user = expectNoPrivateColumns(await response.text())
      // What the console shows about an account is still there.
      expect(user).toMatchObject({ id: target.id, username: 'enrolled', email: 'enrolled@example.com', active: true, mfaEnabled: true })
      expect(user['mfaVerifiedAt']).toEqual(expect.any(String))
      expect(user['roles']).toEqual([])
      expect(user['sessions']).toEqual([])
      expect(user).toHaveProperty('systemUser', null)
    }
  })

  it('carry the same columns after an update', async () => {
    const response = await harness.request(`/api/v1/users/${target.id}`, json(admin.accessToken, { displayName: 'Enrolled Person' }, 'PATCH'))
    expect(response.status).toBe(200)
    const user = expectNoPrivateColumns(await response.text())
    expect(user).toMatchObject({ id: target.id, displayName: 'Enrolled Person', mfaEnabled: true })
    // The update left the stored factor alone.
    const stored = await harness.prisma.user.findUniqueOrThrow({ where: { id: target.id } })
    expect(stored.mfaSecret).toBe(TOTP_SEED)
  })

  it('carry the same columns for a new account', async () => {
    const response = await harness.request('/api/v1/users', json(admin.accessToken, {
      email: 'created@example.com', username: 'created', displayName: 'Created', password: 'Created-fixture-passw0rd!',
    }))
    expect(response.status).toBe(201)
    const user = expectNoPrivateColumns(await response.text())
    expect(user).toMatchObject({ username: 'created', email: 'created@example.com', active: true, roles: [] })
  })

  it('list without private columns', async () => {
    const response = await harness.request('/api/v1/users', { headers: bearer(viewer.accessToken) })
    expect(response.status).toBe(200)
    const text = await response.text()
    expect(text).not.toContain(TOTP_SEED)
    for (const user of (JSON.parse(text) as { users: Record<string, unknown>[] }).users)
      for (const column of PRIVATE_COLUMNS) expect(user).not.toHaveProperty(column)
  })
})
