/**
 * The key store's API against the real server: read-only, behind `iam:keys:read`, and never
 * a private key. Creating, rotating, disabling and signing have no route.
 */
import { randomBytes } from 'node:crypto'
import { beforeAll, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()
const store = await import('../services/key-store.js')
const { IamSigningKeysResponseSchema, IamSigningKeyResponseSchema } = await import('../schemas/browser-contracts.js')
const { buildOpenApiSpec } = await import('../openapi/spec.js')

const kekText = randomBytes(32).toString('hex')
const kek = store.parseKeyEncryptionKey(kekText)
const actor = { source: 'iam-cli', audit: async () => undefined }
const get = (path: string, token?: string, method = 'GET') =>
  harness.request(path, { method, headers: token ? { authorization: `Bearer ${token}` } : {} })
let reader: string
let admin: string

beforeAll(async () => {
  await harness.createUser({ username: 'key-reader', password: 'key-reader-fixture', roles: [{ name: 'KEY_READER', permissions: ['iam:keys:read'] }] })
  // Every other IAM permission, but not the one that reads keys.
  await harness.createUser({ username: 'key-outsider', password: 'key-outsider-fixture', roles: [{ name: 'ALMOST_ADMIN', permissions: ['iam:users:read', 'iam:roles:read', 'iam:roles:write', 'iam:clients:read', 'iam:audit:read'] }] })
  reader = (await harness.login('key-reader', 'key-reader-fixture')).accessToken
  admin = (await harness.login('key-outsider', 'key-outsider-fixture')).accessToken
  await store.createKey(harness.prisma, kek, { name: 'example-backup', description: 'fixture' }, actor)
  await store.rotateKey(harness.prisma, kek, 'example-backup', actor)
  await store.createKey(harness.prisma, kek, { name: 'retired-key' }, actor)
  await store.disableKey(harness.prisma, 'retired-key', actor)
})

describe('GET /api/v1/keys', () => {
  it('needs a token with iam:keys:read', async () => {
    for (const path of ['/api/v1/keys', '/api/v1/keys/example-backup']) {
      expect((await get(path)).status).toBe(401)
      const refused = await get(path, admin)
      expect(refused.status).toBe(403)
      expect(await refused.json()).toMatchObject({ error: 'FORBIDDEN', message: 'Missing permissions: iam:keys:read' })
    }
  })

  it('lists keys with every version, public keys and fingerprints only', async () => {
    const response = await get('/api/v1/keys', reader)
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('no-store')
    const text = await response.text()
    const body = IamSigningKeysResponseSchema.parse(JSON.parse(text))
    expect(body.keys.map((key) => [key.name, key.status, key.currentVersion])).toEqual([['example-backup', 'active', 2], ['retired-key', 'disabled', 1]])
    const [key] = body.keys
    expect(key!.versions.map((version) => [version.version, version.signs])).toEqual([[1, false], [2, true]])
    for (const version of key!.versions) {
      expect(version.fingerprint).toMatch(/^[a-f0-9]{64}$/)
      expect(version.publicKeyPem).toMatch(/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=]+\n-----END PUBLIC KEY-----\n$/)
      expect(Object.keys(version.publicKeyJwk).sort()).toEqual(['crv', 'kty', 'x'])
    }
    // Nothing of the stored rows beyond the public parts leaves the server.
    const rows = await harness.prisma.signingKeyVersion.findMany()
    expect(rows.some((row) => row.sealedPrivateKey !== null)).toBe(true)
    for (const row of rows) {
      if (row.sealedPrivateKey) expect(text).not.toContain(row.sealedPrivateKey)
      expect(text).not.toContain(row.kekId)
    }
    expect(text).not.toMatch(/sealed|kekId|PRIVATE|"d":/)
    expect(text).not.toContain(kekText)
  })

  it('returns one key by its exact name', async () => {
    const response = await get('/api/v1/keys/example-backup', reader)
    expect(response.status).toBe(200)
    expect(IamSigningKeyResponseSchema.parse(await response.json()).key).toMatchObject({ name: 'example-backup', description: 'fixture', currentVersion: 2 })
    for (const name of ['no-such-key', 'Example-Backup', 'example-backup%00', '..', 'a'])
      expect((await get(`/api/v1/keys/${name}`, reader)).status).toBe(404)
  })

  it('has no route that creates, rotates, disables or signs', async () => {
    for (const [method, path] of [['POST', '/api/v1/keys'], ['POST', '/api/v1/keys/example-backup/sign'], ['POST', '/api/v1/keys/example-backup/rotate'],
      ['POST', '/api/v1/keys/example-backup/disable'], ['PUT', '/api/v1/keys/example-backup'], ['PATCH', '/api/v1/keys/example-backup'], ['DELETE', '/api/v1/keys/example-backup']] as const)
      expect((await get(path, reader, method)).status, `${method} ${path}`).toBe(404)
    expect((await store.listKeys(harness.prisma)).map((key) => [key.name, key.status, key.currentVersion])).toEqual([['example-backup', 'active', 2], ['retired-key', 'disabled', 1]])
    const paths = buildOpenApiSpec().paths as Record<string, Record<string, unknown>>
    expect(Object.keys(paths).filter((path) => path.startsWith('/api/v1/keys'))).toEqual(['/api/v1/keys', '/api/v1/keys/{name}'])
    for (const path of ['/api/v1/keys', '/api/v1/keys/{name}']) expect(Object.keys(paths[path]!)).toEqual(['get'])
  })
})
