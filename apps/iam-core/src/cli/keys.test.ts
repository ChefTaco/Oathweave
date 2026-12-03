/**
 * The `keys` commands: argument parsing, and each command run against a database built from
 * the bundled migrations. The output is one JSON object and never holds a private key or the
 * key-encryption key.
 */
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()
const { parseKeys, runKeys, needsKeyEncryptionKey, readBounded } = await import('./keys.js')
const { UsageError, USAGE } = await import('./args.js')
const store = await import('../services/key-store.js')
type KeysRuntime = import('./keys.js').KeysRuntime

const digest = createHash('sha256').update('manifest').digest('hex')
const kekText = randomBytes(32).toString('hex')
const events: { eventType: string }[] = []
let kekReads = 0
const runtime = (text: string | null = kekText): KeysRuntime => ({
  database: harness.prisma,
  keyEncryptionKey: async () => {
    kekReads++
    if (text === null) throw new store.KeyStoreError('KEK_MISSING', 'No key-encryption key is configured')
    return store.parseKeyEncryptionKey(text)
  },
  audit: async (event) => void events.push(event),
})
const run = async (args: string[], text?: string | null) => runKeys(parseKeys(args).command, runtime(text))

describe('keys arguments', () => {
  it('parses each command and its options', () => {
    expect(parseKeys(['list'])).toEqual({ command: { action: 'list' }, envFiles: [], kekStdin: false })
    expect(parseKeys(['list', '--name', 'example-backup', '--env-file', '/etc/oathweave/env']).command).toEqual({ action: 'list', name: 'example-backup' })
    expect(parseKeys(['create', '--name', 'example-backup', '--description', 'Backup exports', '--kek-stdin'])).toEqual({
      command: { action: 'create', name: 'example-backup', description: 'Backup exports' }, envFiles: [], kekStdin: true,
    })
    expect(parseKeys(['rotate', '--name', 'example-backup']).command).toEqual({ action: 'rotate', name: 'example-backup' })
    expect(parseKeys(['disable', '--name', 'example-backup']).command).toEqual({ action: 'disable', name: 'example-backup' })
    expect(parseKeys(['sign', '--name', 'example-backup', '--context', 'example-export/v1', '--digest-sha256', digest, '--create-if-missing', '--rotate-if-sealed', '--kek-stdin'])).toEqual({
      command: { action: 'sign', name: 'example-backup', context: 'example-export/v1', digestSha256: digest, createIfMissing: true, rotateIfSealed: true }, envFiles: [], kekStdin: true,
    })
    expect(parseKeys(['sign', '--name', 'k1', '--context', 'c', '--digest-sha256', digest]).command).toMatchObject({ createIfMissing: false, rotateIfSealed: false })
  })

  it('refuses anything else, and never takes the content to sign or a key on the command line', () => {
    for (const args of [[], ['export'], ['list', '--kek-stdin'], ['disable', '--name', 'k1', '--kek-stdin'], ['create'], ['create', '--name'], ['create', '--name', '--kek-stdin'],
      ['create', '--name', 'a1', '--name', 'b1'], ['rotate', '--name', 'k1', '--create-if-missing'], ['sign', '--name', 'k1', '--context', 'c'],
      ['sign', '--name', 'k1', '--context', 'c', '--digest-sha256', 'not-a-digest'], ['sign', '--name', 'k1', '--context', 'c', '--digest-sha256', digest, '--message', 'text'],
      ['sign', '--name', 'k1', '--context', 'c', '--digest-sha256', digest, '--kek', kekText], ['create', '--name', 'k1', '--private-key', 'x']])
      expect(() => parseKeys(args), args.join(' ')).toThrow(UsageError)
    expect(needsKeyEncryptionKey({ action: 'list' })).toBe(false)
    expect(needsKeyEncryptionKey({ action: 'disable', name: 'k1' })).toBe(false)
    for (const action of ['create', 'rotate'] as const) expect(needsKeyEncryptionKey({ action, name: 'k1' })).toBe(true)
    expect(USAGE).toContain('keys sign --name NAME --context CONTEXT --digest-sha256 HEX')
  })

  it('reads the key-encryption key from standard input, bounded', async () => {
    const stream = async function* (parts: string[]) { for (const part of parts) yield Buffer.from(part) }
    expect((await readBounded(stream([kekText.slice(0, 10), kekText.slice(10), '\n']))).toString()).toBe(`${kekText}\n`)
    await expect(readBounded(stream(['x'.repeat(5000)]))).rejects.toThrow(UsageError)
  })
})

describe('keys commands on a migrated database', () => {
  it('create, sign, rotate, list and disable print public data only', async () => {
    const created = await run(['create', '--name', 'example-backup', '--description', 'Backup exports'])
    expect(created).toMatchObject({ code: 0, output: { key: { name: 'example-backup', currentVersion: 1, status: 'active' } } })

    const signed = await run(['sign', '--name', 'example-backup', '--context', 'example-export/v1', '--digest-sha256', digest])
    expect(signed.code).toBe(0)
    const signature = signed.output['signature'] as import('../services/key-store.js').SignatureView
    expect(signature).toMatchObject({ name: 'example-backup', version: 1, context: 'example-export/v1', digestSha256: digest, created: false, rotated: false })
    expect(verify(null, store.signedMessage('example-backup', 'example-export/v1', digest), createPublicKey(signature.publicKeyPem), Buffer.from(signature.signature, 'base64'))).toBe(true)

    expect(await run(['rotate', '--name', 'example-backup'])).toMatchObject({ code: 0, output: { key: { currentVersion: 2 } } })
    const before = kekReads
    const listed = await run(['list'], null)
    expect(listed).toMatchObject({ code: 0, output: { keys: [{ name: 'example-backup', currentVersion: 2, versions: [{ version: 1, signs: false }, { version: 2, signs: true }] }] } })
    expect(await run(['list', '--name', 'no-such-key'], null)).toEqual({ code: 0, output: { keys: [] } })
    expect(await run(['disable', '--name', 'example-backup'], null)).toMatchObject({ code: 0, output: { key: { status: 'disabled' } } })
    // Listing and disabling never load the key-encryption key.
    expect(kekReads).toBe(before)
    expect(events.map((event) => event.eventType)).toEqual(['key.created', 'key.signed', 'key.rotated', 'key.disabled'])
    for (const result of [created, signed, listed]) {
      const text = JSON.stringify(result.output)
      expect(text).not.toContain(kekText)
      expect(text).not.toMatch(/sealed|kekId|PRIVATE|"d":/)
    }
  })

  it('reports a refusal as one JSON error with its code and exit status 1', async () => {
    expect(await run(['sign', '--name', 'example-backup', '--context', 'c', '--digest-sha256', digest])).toMatchObject({ code: 1, output: { error: { code: 'KEY_DISABLED' } } })
    expect(await run(['rotate', '--name', 'no-such-key'])).toMatchObject({ code: 1, output: { error: { code: 'KEY_NOT_FOUND' } } })
    expect(await run(['create', '--name', 'second-key'], null)).toMatchObject({ code: 1, output: { error: { code: 'KEK_MISSING' } } })
    expect(await run(['create', '--name', 'second-key'], 'not a key')).toMatchObject({ code: 1, output: { error: { code: 'KEK_INVALID' } } })
    expect(await run(['list', '--name', 'second-key'], null)).toEqual({ code: 0, output: { keys: [] } })
    // First export of an installation, then the same database under another key-encryption key.
    const first = await run(['sign', '--name', 'second-key', '--context', 'c', '--digest-sha256', digest, '--create-if-missing', '--rotate-if-sealed'])
    expect(first).toMatchObject({ code: 0, output: { signature: { version: 1, created: true, rotated: false } } })
    const other = randomBytes(32).toString('hex')
    expect(await run(['sign', '--name', 'second-key', '--context', 'c', '--digest-sha256', digest], other)).toMatchObject({ code: 1, output: { error: { code: 'KEY_SEALED' } } })
    expect(await run(['sign', '--name', 'second-key', '--context', 'c', '--digest-sha256', digest, '--rotate-if-sealed'], other)).toMatchObject({
      code: 0, output: { signature: { version: 2, rotated: true, rotationReason: 'key-encryption-key-changed' } },
    })
  })
})
