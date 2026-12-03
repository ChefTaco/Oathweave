/**
 * The key store against a database built from the bundled migrations: keys are created,
 * rotated, used and disabled; private keys exist only sealed under the key-encryption key;
 * every change and every signature records an audit event, or does not happen.
 */
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()
const store = await import('./key-store.js')
type KeyAuditEvent = import('./key-store.js').KeyAuditEvent

const newKek = () => randomBytes(32).toString('hex')
const kekText = newKek()
const kek = store.parseKeyEncryptionKey(kekText)
const events: KeyAuditEvent[] = []
const actor = { source: 'iam-cli', audit: async (event: KeyAuditEvent) => void events.push(event) }
const digest = (text: string) => createHash('sha256').update(text).digest('hex')
const CONTEXT = 'example-export/v1'
const hasOpenssl = spawnSync('openssl', ['version']).status === 0

function verifies(signature: { name: string; context: string; digestSha256: string; signature: string; publicKeyPem: string }): boolean {
  return verify(null, store.signedMessage(signature.name, signature.context, signature.digestSha256), createPublicKey(signature.publicKeyPem), Buffer.from(signature.signature, 'base64'))
}

describe('key-encryption key', () => {
  it('is 64 hexadecimal characters and is never echoed in a refusal', () => {
    for (const bad of ['', 'short', `${kekText}00`, kekText.slice(2), 'g'.repeat(64), '0'.repeat(64)]) {
      let message = ''
      try {
        store.parseKeyEncryptionKey(bad)
      } catch (error) {
        message = (error as Error).message
        expect(error).toMatchObject({ code: 'KEK_INVALID' })
      }
      expect(message).not.toBe('')
      if (bad.length > 8) expect(message).not.toContain(bad)
    }
    expect(store.parseKeyEncryptionKey(`${kekText}\n`).id).toBe(kek.id)
    expect(store.parseKeyEncryptionKey(Buffer.from(kekText.toUpperCase())).id).toBe(kek.id)
    expect(kek.id).toMatch(/^[a-f0-9]{32}$/)
    expect(kekText).not.toContain(kek.id)
  })

  it('is read only from an absolute, owner-only regular file', () => {
    const directory = mkdtempSync(join(tmpdir(), 'oathweave-kek-'))
    const file = join(directory, 'kek')
    writeFileSync(file, `${kekText}\n`, { mode: 0o600 })
    expect(store.readKeyEncryptionKeyFile(file).id).toBe(kek.id)
    chmodSync(file, 0o640)
    expect(() => store.readKeyEncryptionKeyFile(file)).toThrow(/readable by its owner only/)
    chmodSync(file, 0o600)
    symlinkSync(file, join(directory, 'link'))
    expect(() => store.readKeyEncryptionKeyFile(join(directory, 'link'))).toThrow(/regular file/)
    expect(() => store.readKeyEncryptionKeyFile('relative/kek')).toThrow(/absolute path/)
    expect(() => store.readKeyEncryptionKeyFile(join(directory, 'missing'))).toThrowError(expect.objectContaining({ code: 'KEK_MISSING' }))
  })
})

describe('key store', () => {
  it('creates a key whose private key is stored only sealed', async () => {
    const key = await store.createKey(harness.prisma, kek, { name: 'example-backup', description: 'fixture' }, actor)
    expect(key).toMatchObject({ name: 'example-backup', algorithm: 'Ed25519', status: 'active', currentVersion: 1, description: 'fixture' })
    expect(key.versions).toHaveLength(1)
    const [version] = key.versions
    expect(version).toMatchObject({ version: 1, signs: true, retiredAt: null, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519' } })
    // The fingerprint is the SHA-256 of the SPKI DER, as openssl prints it.
    expect(version!.fingerprint).toBe(createHash('sha256').update(createPublicKey(version!.publicKeyPem).export({ type: 'spki', format: 'der' })).digest('hex'))
    expect(Object.keys(version!.publicKeyJwk).sort()).toEqual(['crv', 'kty', 'x'])
    expect(JSON.stringify(key)).not.toMatch(/sealed|kekId|"d"/)

    const row = await harness.prisma.signingKeyVersion.findUniqueOrThrow({ where: { fingerprint: version!.fingerprint } })
    expect(row.sealedPrivateKey).toMatch(/^v1\.[\w-]+\.[\w-]+\.[\w-]+$/)
    expect(row.kekId).toBe(kek.id)
    // Neither the key-encryption key nor an unsealed private key is in the row.
    expect(JSON.stringify(row)).not.toContain(kekText)
    expect(JSON.stringify(row)).not.toContain('PRIVATE KEY')
    expect(events.at(-1)).toMatchObject({ eventType: 'key.created', category: 'ADMIN', actorType: 'SYSTEM', source: 'iam-cli', resourceType: 'signing_key', resourceId: 'example-backup', detail: { version: 1, fingerprint: version!.fingerprint } })

    await expect(store.createKey(harness.prisma, kek, { name: 'example-backup' }, actor)).rejects.toMatchObject({ code: 'KEY_EXISTS' })
    for (const name of ['A', 'a', 'has space', 'trailing-', '-leading', 'x'.repeat(65)])
      await expect(store.createKey(harness.prisma, kek, { name }, actor)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  })

  it('signs a framed digest, verifiable with the listed public key alone', async () => {
    const before = events.length
    const signature = await store.signDigest(harness.prisma, kek, { name: 'example-backup', context: CONTEXT, digestSha256: digest('manifest') }, actor)
    expect(signature).toMatchObject({ name: 'example-backup', version: 1, algorithm: 'Ed25519', format: 'oathweave-key-store-signature/v1', context: CONTEXT, created: false, rotated: false })
    expect(Buffer.from(signature.signature, 'base64')).toHaveLength(64)
    expect(store.signedMessage('example-backup', CONTEXT, digest('manifest')).toString()).toBe(
      `oathweave-key-store-signature/v1\nkey:example-backup\ncontext:${CONTEXT}\nsha256:${digest('manifest')}\n`,
    )
    expect(verifies(signature)).toBe(true)
    // Another digest, context or key name is another message.
    expect(verifies({ ...signature, digestSha256: digest('other') })).toBe(false)
    expect(verifies({ ...signature, context: 'other-context' })).toBe(false)
    expect(verifies({ ...signature, name: 'other-key' })).toBe(false)
    const [listed] = await store.listKeys(harness.prisma, 'example-backup')
    expect(listed!.versions[0]).toMatchObject({ fingerprint: signature.fingerprint, publicKeyPem: signature.publicKeyPem })
    expect(events.slice(before)).toEqual([expect.objectContaining({ eventType: 'key.signed', resourceId: 'example-backup', detail: { version: 1, fingerprint: signature.fingerprint, context: CONTEXT, digestSha256: digest('manifest') } })])
    expect(JSON.stringify(signature)).not.toMatch(/sealed|kekId|PRIVATE/)

    for (const bad of [{ digestSha256: 'abc' }, { digestSha256: digest('x').toUpperCase() }, { context: 'Has Space' }, { context: '' }])
      await expect(store.signDigest(harness.prisma, kek, { name: 'example-backup', context: CONTEXT, digestSha256: digest('x'), ...bad }, actor)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
    await expect(store.signDigest(harness.prisma, kek, { name: 'no-such-key', context: CONTEXT, digestSha256: digest('x') }, actor)).rejects.toMatchObject({ code: 'KEY_NOT_FOUND' })
  })

  it.skipIf(!hasOpenssl)('makes signatures that openssl verifies from the PEM, and fingerprints openssl reproduces', async () => {
    const signature = await store.signDigest(harness.prisma, kek, { name: 'example-backup', context: CONTEXT, digestSha256: digest('openssl') }, actor)
    const directory = mkdtempSync(join(tmpdir(), 'oathweave-openssl-'))
    writeFileSync(join(directory, 'key.pem'), signature.publicKeyPem)
    writeFileSync(join(directory, 'message'), `oathweave-key-store-signature/v1\nkey:example-backup\ncontext:${CONTEXT}\nsha256:${digest('openssl')}\n`)
    writeFileSync(join(directory, 'signature'), Buffer.from(signature.signature, 'base64'))
    const check = (message: string) =>
      spawnSync('openssl', ['pkeyutl', '-verify', '-pubin', '-inkey', join(directory, 'key.pem'), '-rawin', '-in', join(directory, message), '-sigfile', join(directory, 'signature')]).status
    expect(check('message')).toBe(0)
    writeFileSync(join(directory, 'changed'), `oathweave-key-store-signature/v1\nkey:example-backup\ncontext:${CONTEXT}\nsha256:${digest('changed')}\n`)
    expect(check('changed')).not.toBe(0)
    const der = spawnSync('openssl', ['pkey', '-pubin', '-in', join(directory, 'key.pem'), '-outform', 'DER'])
    expect(createHash('sha256').update(der.stdout).digest('hex')).toBe(signature.fingerprint)
  })

  it('returns no signature and changes nothing when the audit event cannot be recorded', async () => {
    const failing = { source: 'iam-cli', audit: async () => Promise.reject(new Error('queue unavailable')) }
    await expect(store.signDigest(harness.prisma, kek, { name: 'example-backup', context: CONTEXT, digestSha256: digest('x') }, failing)).rejects.toMatchObject({ code: 'AUDIT_FAILED' })
    await expect(store.createKey(harness.prisma, kek, { name: 'unaudited' }, failing)).rejects.toMatchObject({ code: 'AUDIT_FAILED' })
    expect(await store.listKeys(harness.prisma, 'unaudited')).toEqual([])
    await expect(store.rotateKey(harness.prisma, kek, 'example-backup', failing)).rejects.toMatchObject({ code: 'AUDIT_FAILED' })
    await expect(store.disableKey(harness.prisma, 'example-backup', failing)).rejects.toMatchObject({ code: 'AUDIT_FAILED' })
    expect((await store.listKeys(harness.prisma, 'example-backup'))[0]).toMatchObject({ status: 'active', currentVersion: 1 })
    expect(await harness.prisma.signingKeyVersion.count({ where: { key: { name: 'example-backup' }, sealedPrivateKey: null } })).toBe(0)
  })

  it('rotates to a new version, keeps the old public key and erases the old private key', async () => {
    const [before] = await store.listKeys(harness.prisma, 'example-backup')
    const old = await store.signDigest(harness.prisma, kek, { name: 'example-backup', context: CONTEXT, digestSha256: digest('before rotation') }, actor)
    const rotated = await store.rotateKey(harness.prisma, kek, 'example-backup', actor)
    expect(rotated).toMatchObject({ currentVersion: 2, status: 'active' })
    expect(rotated.versions.map((version) => [version.version, version.signs])).toEqual([[1, false], [2, true]])
    expect(rotated.versions[0]).toMatchObject({ fingerprint: before!.versions[0]!.fingerprint, publicKeyPem: before!.versions[0]!.publicKeyPem })
    expect(rotated.versions[0]!.retiredAt).not.toBeNull()
    expect(rotated.versions[1]!.fingerprint).not.toBe(rotated.versions[0]!.fingerprint)
    expect(events.at(-1)).toMatchObject({ eventType: 'key.rotated', resourceId: 'example-backup', detail: { version: 2, previousVersion: 1, previousFingerprint: before!.versions[0]!.fingerprint, reason: 'requested' } })
    expect((await harness.prisma.signingKeyVersion.findUniqueOrThrow({ where: { fingerprint: before!.versions[0]!.fingerprint } })).sealedPrivateKey).toBeNull()

    const signature = await store.signDigest(harness.prisma, kek, { name: 'example-backup', context: CONTEXT, digestSha256: digest('after rotation') }, actor)
    expect(signature).toMatchObject({ version: 2, fingerprint: rotated.versions[1]!.fingerprint })
    expect(verifies(signature)).toBe(true)
    // A signature from before the rotation still verifies with the version 1 key that stays listed.
    expect(verifies({ ...old, publicKeyPem: rotated.versions[0]!.publicKeyPem })).toBe(true)
    await expect(store.rotateKey(harness.prisma, kek, 'no-such-key', actor)).rejects.toMatchObject({ code: 'KEY_NOT_FOUND' })
  })

  it('refuses to sign under another key-encryption key, and rotates only when asked', async () => {
    const other = store.parseKeyEncryptionKey(newKek())
    const request = { name: 'example-backup', context: CONTEXT, digestSha256: digest('restored elsewhere') }
    await expect(store.signDigest(harness.prisma, other, request, actor)).rejects.toMatchObject({ code: 'KEY_SEALED', message: expect.stringContaining('another key-encryption key') })
    expect((await store.listKeys(harness.prisma, 'example-backup'))[0]!.currentVersion).toBe(2)

    const before = events.length
    const signature = await store.signDigest(harness.prisma, other, { ...request, rotateIfSealed: true }, actor)
    expect(signature).toMatchObject({ version: 3, rotated: true, rotationReason: 'key-encryption-key-changed', created: false })
    expect(verifies(signature)).toBe(true)
    expect(events.slice(before).map((event) => event.eventType)).toEqual(['key.rotated', 'key.signed'])
    expect(events[before]).toMatchObject({ detail: { version: 3, previousVersion: 2, reason: 'key-encryption-key-changed' } })
    const [key] = await store.listKeys(harness.prisma, 'example-backup')
    expect(key!.versions.map((version) => version.version)).toEqual([1, 2, 3])
    // The earlier key-encryption key no longer opens the current version.
    await expect(store.signDigest(harness.prisma, kek, request, actor)).rejects.toMatchObject({ code: 'KEY_SEALED' })
    // A sealed key that was changed in the database is told apart from one under another key.
    const row = await harness.prisma.signingKeyVersion.findUniqueOrThrow({ where: { fingerprint: signature.fingerprint } })
    await harness.prisma.signingKeyVersion.update({ where: { id: row.id }, data: { sealedPrivateKey: row.sealedPrivateKey!.replace(/.$/, (last) => (last === 'A' ? 'B' : 'A')) } })
    await expect(store.signDigest(harness.prisma, other, request, actor)).rejects.toMatchObject({ code: 'KEY_SEALED', message: expect.stringContaining('was changed') })
    expect(await store.signDigest(harness.prisma, other, { ...request, rotateIfSealed: true }, actor)).toMatchObject({ version: 4, rotated: true, rotationReason: 'private-key-unusable' })
  })

  it('creates a missing key on a first signature only when asked', async () => {
    const request = { name: 'first-export', context: CONTEXT, digestSha256: digest('first') }
    await expect(store.signDigest(harness.prisma, kek, request, actor)).rejects.toMatchObject({ code: 'KEY_NOT_FOUND' })
    const before = events.length
    const signature = await store.signDigest(harness.prisma, kek, { ...request, createIfMissing: true }, actor)
    expect(signature).toMatchObject({ version: 1, created: true, rotated: false })
    expect(verifies(signature)).toBe(true)
    expect(events.slice(before).map((event) => event.eventType)).toEqual(['key.created', 'key.signed'])
    expect(await store.signDigest(harness.prisma, kek, { ...request, createIfMissing: true }, actor)).toMatchObject({ version: 1, created: false })
  })

  it('disables a key for good: no signature, no rotation, public keys still listed', async () => {
    const disabled = await store.disableKey(harness.prisma, 'first-export', actor)
    expect(disabled).toMatchObject({ status: 'disabled', currentVersion: 1 })
    expect(disabled.disabledAt).not.toBeNull()
    expect(disabled.versions).toHaveLength(1)
    expect(disabled.versions[0]).toMatchObject({ signs: false, publicKeyJwk: { kty: 'OKP' } })
    expect(events.at(-1)).toMatchObject({ eventType: 'key.disabled', resourceId: 'first-export', detail: { versions: 1, fingerprint: disabled.versions[0]!.fingerprint } })
    expect(await harness.prisma.signingKeyVersion.count({ where: { key: { name: 'first-export' }, NOT: { sealedPrivateKey: null } } })).toBe(0)
    const request = { name: 'first-export', context: CONTEXT, digestSha256: digest('x'), createIfMissing: true, rotateIfSealed: true }
    await expect(store.signDigest(harness.prisma, kek, request, actor)).rejects.toMatchObject({ code: 'KEY_DISABLED' })
    await expect(store.rotateKey(harness.prisma, kek, 'first-export', actor)).rejects.toMatchObject({ code: 'KEY_DISABLED' })
    await expect(store.createKey(harness.prisma, kek, { name: 'first-export' }, actor)).rejects.toMatchObject({ code: 'KEY_EXISTS' })
    const count = events.length
    expect(await store.disableKey(harness.prisma, 'first-export', actor)).toMatchObject({ status: 'disabled' })
    expect(events).toHaveLength(count)
    await expect(store.disableKey(harness.prisma, 'no-such-key', actor)).rejects.toMatchObject({ code: 'KEY_NOT_FOUND' })
  })
})
