import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as signMessage,
  type KeyObject,
} from 'node:crypto'
import { lstatSync, readFileSync } from 'node:fs'
import type { Prisma, PrismaClient } from '../db/generated/index.js'

/**
 * The key store: named Ed25519 signing keys with versions.
 *
 * - A key has versions. Rotation adds one; only the newest signs; every version's public key
 *   stays listed, so signatures made before a rotation can still be verified.
 * - A private key exists only sealed (AES-256-GCM) under a key derived from the key-encryption
 *   key (KEK). The KEK comes from configuration (`IAM_KEY_STORE_KEK_FILE`, or standard input
 *   for one CLI call) and is never written to the database, printed or logged. Nothing here
 *   returns a private key.
 * - Rotation and disabling erase the private keys they retire, so a later loss of the KEK
 *   cannot bring an old key back.
 * - A signature never covers bytes the caller chose freely: it covers a short framed message
 *   that names the key, a context and a SHA-256 digest (`signedMessage`). A signature made
 *   for one context cannot be presented for another.
 * - Creating, rotating, signing and disabling each record an audit event; when the event
 *   cannot be recorded, the change is undone and no signature is returned.
 */

export const KEY_ALGORITHM = 'Ed25519'
export const SIGNATURE_FORMAT = 'oathweave-key-store-signature/v1'
export const KEY_NAME_PATTERN = /^[a-z][a-z0-9-]{0,62}[a-z0-9]$/
export const SIGNING_CONTEXT_PATTERN = /^[a-z][a-z0-9./-]{0,63}$/
const DIGEST_PATTERN = /^[a-f0-9]{64}$/
const KEK_BYTES = 32

export type KeyStoreErrorCode =
  | 'INVALID_INPUT'
  | 'KEK_MISSING'
  | 'KEK_INVALID'
  | 'KEY_NOT_FOUND'
  | 'KEY_EXISTS'
  | 'KEY_DISABLED'
  | 'KEY_SEALED'
  | 'KEY_UNUSABLE'
  | 'AUDIT_FAILED'

export class KeyStoreError extends Error {
  constructor(
    public readonly code: KeyStoreErrorCode,
    message: string,
  ) {
    super(message)
    this.name = 'KeyStoreError'
  }
}

/** A loaded key-encryption key. Holds only what is derived from it. */
export interface KeyEncryptionKey {
  /** A label derived from the KEK: tells which KEK sealed a version without revealing it. */
  readonly id: string
  readonly seal: (plaintext: Buffer, binding: string) => string
  readonly open: (envelope: string, binding: string) => Buffer
}

const derive = (kek: Buffer, purpose: string, length: number): Buffer =>
  Buffer.from(hkdfSync('sha256', kek, Buffer.alloc(0), `oathweave-key-store/${purpose}/v1`, length))

/**
 * The KEK is 32 random bytes written as 64 hexadecimal characters (`openssl rand -hex 32`),
 * optionally followed by one line end. Anything else is refused, without echoing it.
 */
export function parseKeyEncryptionKey(material: Buffer | string): KeyEncryptionKey {
  const text = (typeof material === 'string' ? material : material.toString('latin1')).replace(/\r?\n$/, '')
  if (!/^[A-Fa-f0-9]{64}$/.test(text))
    throw new KeyStoreError('KEK_INVALID', 'The key-encryption key must be exactly 64 hexadecimal characters (32 random bytes: openssl rand -hex 32)')
  const kek = Buffer.from(text, 'hex')
  if (kek.length !== KEK_BYTES || kek.every((byte) => byte === kek[0]))
    throw new KeyStoreError('KEK_INVALID', 'The key-encryption key must be 32 random bytes')
  const wrapKey = derive(kek, 'wrap', 32)
  const id = derive(kek, 'kek-id', 16).toString('hex')
  kek.fill(0)
  const encode = (part: Buffer) => part.toString('base64url')
  return {
    id,
    seal(plaintext, binding) {
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', wrapKey, iv)
      cipher.setAAD(Buffer.from(binding, 'utf8'))
      const body = Buffer.concat([cipher.update(plaintext), cipher.final()])
      return ['v1', encode(iv), encode(cipher.getAuthTag()), encode(body)].join('.')
    },
    open(envelope, binding) {
      const parts = envelope.split('.')
      if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Unknown envelope')
      const decipher = createDecipheriv('aes-256-gcm', wrapKey, Buffer.from(parts[1]!, 'base64url'))
      decipher.setAAD(Buffer.from(binding, 'utf8'))
      decipher.setAuthTag(Buffer.from(parts[2]!, 'base64url'))
      return Buffer.concat([decipher.update(Buffer.from(parts[3]!, 'base64url')), decipher.final()])
    },
  }
}

/**
 * Reads the KEK from the file `IAM_KEY_STORE_KEK_FILE` names: an absolute path to a regular
 * file that only its owner can read. Errors name the path, never the contents.
 */
export function readKeyEncryptionKeyFile(path: string): KeyEncryptionKey {
  if (!path.startsWith('/')) throw new KeyStoreError('KEK_INVALID', 'IAM_KEY_STORE_KEK_FILE must be an absolute path')
  let material: Buffer
  try {
    const status = lstatSync(path)
    if (!status.isFile()) throw new KeyStoreError('KEK_INVALID', `The key-encryption key file ${path} must be a regular file, not a link or directory`)
    if ((status.mode & 0o077) !== 0)
      throw new KeyStoreError('KEK_INVALID', `The key-encryption key file ${path} must be readable by its owner only (chmod 600)`)
    material = readFileSync(path)
  } catch (error) {
    if (error instanceof KeyStoreError) throw error
    throw new KeyStoreError('KEK_MISSING', `The key-encryption key file ${path} cannot be read (${(error as NodeJS.ErrnoException).code ?? 'error'})`)
  }
  return parseKeyEncryptionKey(material)
}

/** The exact bytes a key-store signature covers. Verifiers rebuild them from the same three values. */
export function signedMessage(name: string, context: string, digestSha256: string): Buffer {
  if (!KEY_NAME_PATTERN.test(name)) throw new KeyStoreError('INVALID_INPUT', 'A key name is 2 to 64 lowercase letters, digits and hyphens, starting with a letter')
  if (!SIGNING_CONTEXT_PATTERN.test(context))
    throw new KeyStoreError('INVALID_INPUT', 'A signing context is 1 to 64 lowercase letters, digits, dots, slashes and hyphens, starting with a letter')
  if (!DIGEST_PATTERN.test(digestSha256)) throw new KeyStoreError('INVALID_INPUT', 'The digest must be a SHA-256 digest as 64 lowercase hexadecimal characters')
  return Buffer.from(`${SIGNATURE_FORMAT}\nkey:${name}\ncontext:${context}\nsha256:${digestSha256}\n`, 'utf8')
}

/** SHA-256 of the public key's SubjectPublicKeyInfo (DER), lowercase hex: what `openssl pkey -pubin -outform DER | sha256sum` prints. */
export function publicKeyFingerprint(publicKey: KeyObject): string {
  return createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex')
}

export interface PublicJwk {
  kty: 'OKP'
  crv: 'Ed25519'
  x: string
}

export interface KeyVersionView {
  version: number
  fingerprint: string
  publicKeyJwk: PublicJwk
  publicKeyPem: string
  createdAt: string
  retiredAt: string | null
  /** True for the one version that signs: the newest, of an active key, with its private key present. */
  signs: boolean
}

export interface KeyView {
  name: string
  algorithm: string
  description: string | null
  status: 'active' | 'disabled'
  createdAt: string
  disabledAt: string | null
  currentVersion: number
  versions: KeyVersionView[]
}

export interface SignatureView {
  name: string
  version: number
  algorithm: string
  format: string
  context: string
  digestSha256: string
  fingerprint: string
  publicKeyJwk: PublicJwk
  publicKeyPem: string
  /** Detached Ed25519 signature over `signedMessage(name, context, digestSha256)`, base64. */
  signature: string
  signedAt: string
  /** This call created the key (`createIfMissing`). */
  created: boolean
  /** This call rotated the key because its private key could not be opened (`rotateIfSealed`). */
  rotated: boolean
  rotationReason: string | null
}

export type KeyAuditEvent = {
  eventType: 'key.created' | 'key.rotated' | 'key.signed' | 'key.disabled'
  category: 'ADMIN'
  actorType: 'SYSTEM' | 'USER' | 'SERVICE_ACCOUNT'
  actorId?: string
  action: string
  outcome: 'SUCCESS'
  resourceType: 'signing_key'
  resourceId: string
  source: string
  detail: Record<string, unknown>
}

export interface KeyActor {
  /** Where the operation came from, for the audit event: `iam-cli` for the command line. */
  source: string
  actorType?: 'SYSTEM' | 'USER' | 'SERVICE_ACCOUNT'
  actorId?: string
  audit: (event: KeyAuditEvent) => Promise<unknown>
}

type Database = PrismaClient
type Transaction = Prisma.TransactionClient
type StoredKey = Prisma.SigningKeyGetPayload<{ include: { versions: true } }>
type StoredVersion = StoredKey['versions'][number]

const VERSIONS = { include: { versions: { orderBy: { version: 'asc' as const } } } }

function parseJwk(stored: string): PublicJwk {
  const value = JSON.parse(stored) as Record<string, unknown>
  if (value['kty'] !== 'OKP' || value['crv'] !== 'Ed25519' || typeof value['x'] !== 'string') throw new KeyStoreError('KEY_UNUSABLE', 'A stored public key is not an Ed25519 key')
  return { kty: 'OKP', crv: 'Ed25519', x: value['x'] }
}

const publicKeyOf = (jwk: PublicJwk): KeyObject => createPublicKey({ key: { ...jwk }, format: 'jwk' })
const pemOf = (jwk: PublicJwk): string => publicKeyOf(jwk).export({ type: 'spki', format: 'pem' }).toString()
const current = (key: StoredKey): StoredVersion | undefined => key.versions[key.versions.length - 1]
const binding = (name: string, version: number, fingerprint: string): string => `oathweave-key-store/v1\n${name}\n${version}\n${fingerprint}`

function view(key: StoredKey): KeyView {
  const newest = current(key)
  return {
    name: key.name,
    algorithm: key.algorithm,
    description: key.description,
    status: key.status === 'disabled' ? 'disabled' : 'active',
    createdAt: key.createdAt.toISOString(),
    disabledAt: key.disabledAt?.toISOString() ?? null,
    currentVersion: newest?.version ?? 0,
    versions: key.versions.map((version) => {
      const jwk = parseJwk(version.publicKeyJwk)
      return {
        version: version.version,
        fingerprint: version.fingerprint,
        publicKeyJwk: jwk,
        publicKeyPem: pemOf(jwk),
        createdAt: version.createdAt.toISOString(),
        retiredAt: version.retiredAt?.toISOString() ?? null,
        signs: key.status === 'active' && version.id === newest?.id && version.sealedPrivateKey !== null,
      }
    }),
  }
}

function requireName(name: string): void {
  if (!KEY_NAME_PATTERN.test(name)) throw new KeyStoreError('INVALID_INPUT', 'A key name is 2 to 64 lowercase letters, digits and hyphens, starting with a letter')
}

async function record(actor: KeyActor, event: Pick<KeyAuditEvent, 'eventType' | 'action' | 'resourceId' | 'detail'>): Promise<void> {
  try {
    await actor.audit({
      ...event,
      category: 'ADMIN',
      actorType: actor.actorType ?? 'SYSTEM',
      ...(actor.actorId !== undefined ? { actorId: actor.actorId } : {}),
      outcome: 'SUCCESS',
      resourceType: 'signing_key',
      source: actor.source,
    })
  } catch (error) {
    throw new KeyStoreError('AUDIT_FAILED', `The audit event could not be recorded, so nothing was changed or signed (${error instanceof Error ? error.message : 'error'})`)
  }
}

/** A new version of `key`: a fresh pair, its private key sealed under `kek`. Earlier versions lose theirs. */
async function addVersion(transaction: Transaction, kek: KeyEncryptionKey, key: { id: string; name: string }, version: number): Promise<StoredVersion> {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const fingerprint = publicKeyFingerprint(publicKey)
  const jwk = publicKey.export({ format: 'jwk' }) as PublicJwk
  const der = privateKey.export({ type: 'pkcs8', format: 'der' })
  const sealedPrivateKey = kek.seal(der, binding(key.name, version, fingerprint))
  der.fill(0)
  const now = new Date()
  await transaction.signingKeyVersion.updateMany({
    where: { keyId: key.id, version: { lt: version } },
    data: { sealedPrivateKey: null },
  })
  await transaction.signingKeyVersion.updateMany({ where: { keyId: key.id, version: { lt: version }, retiredAt: null }, data: { retiredAt: now } })
  return transaction.signingKeyVersion.create({
    data: { keyId: key.id, version, fingerprint, publicKeyJwk: JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x }), sealedPrivateKey, kekId: kek.id },
  })
}

async function find(database: Database | Transaction, name: string): Promise<StoredKey | null> {
  return database.signingKey.findUnique({ where: { name }, ...VERSIONS })
}

async function reload(database: Database | Transaction, name: string): Promise<KeyView> {
  const key = await find(database, name)
  if (!key) throw new KeyStoreError('KEY_NOT_FOUND', `There is no key named ${name}`)
  return view(key)
}

/** Keys with every version's public key and fingerprint. Never private material. */
export async function listKeys(database: Database, name?: string): Promise<KeyView[]> {
  if (name !== undefined) requireName(name)
  const keys = await database.signingKey.findMany({ ...(name !== undefined ? { where: { name } } : {}), orderBy: { name: 'asc' }, ...VERSIONS })
  return keys.map(view)
}

export async function createKey(database: Database, kek: KeyEncryptionKey, input: { name: string; description?: string | undefined }, actor: KeyActor): Promise<KeyView> {
  requireName(input.name)
  if (input.description !== undefined && input.description.length > 200) throw new KeyStoreError('INVALID_INPUT', 'A key description is at most 200 characters')
  return database.$transaction(async (transaction) => {
    if (await transaction.signingKey.findUnique({ where: { name: input.name } })) throw new KeyStoreError('KEY_EXISTS', `A key named ${input.name} already exists; rotate it for a new version`)
    const key = await transaction.signingKey.create({ data: { name: input.name, description: input.description ?? null } })
    const version = await addVersion(transaction, kek, key, 1)
    await record(actor, { eventType: 'key.created', action: 'create', resourceId: key.name, detail: { version: 1, fingerprint: version.fingerprint, algorithm: KEY_ALGORITHM } })
    return reload(transaction, key.name)
  })
}

export async function rotateKey(database: Database, kek: KeyEncryptionKey, name: string, actor: KeyActor, reason = 'requested'): Promise<KeyView> {
  requireName(name)
  return database.$transaction(async (transaction) => {
    const key = await find(transaction, name)
    if (!key) throw new KeyStoreError('KEY_NOT_FOUND', `There is no key named ${name}`)
    if (key.status !== 'active') throw new KeyStoreError('KEY_DISABLED', `The key ${name} is disabled and cannot be rotated; create a key under another name`)
    const previous = current(key)
    const version = await addVersion(transaction, kek, key, (previous?.version ?? 0) + 1)
    await record(actor, {
      eventType: 'key.rotated',
      action: 'rotate',
      resourceId: name,
      detail: { version: version.version, fingerprint: version.fingerprint, previousVersion: previous?.version ?? null, previousFingerprint: previous?.fingerprint ?? null, reason },
    })
    return reload(transaction, name)
  })
}

/** Permanent: every private key of the key is erased. Its public keys stay listed for verification. */
export async function disableKey(database: Database, name: string, actor: KeyActor): Promise<KeyView> {
  requireName(name)
  return database.$transaction(async (transaction) => {
    const key = await find(transaction, name)
    if (!key) throw new KeyStoreError('KEY_NOT_FOUND', `There is no key named ${name}`)
    if (key.status === 'disabled') return view(key)
    const now = new Date()
    await transaction.signingKeyVersion.updateMany({ where: { keyId: key.id }, data: { sealedPrivateKey: null } })
    await transaction.signingKeyVersion.updateMany({ where: { keyId: key.id, retiredAt: null }, data: { retiredAt: now } })
    await transaction.signingKey.update({ where: { id: key.id }, data: { status: 'disabled', disabledAt: now } })
    await record(actor, { eventType: 'key.disabled', action: 'disable', resourceId: name, detail: { versions: key.versions.length, fingerprint: current(key)?.fingerprint ?? null } })
    return reload(transaction, name)
  })
}

/** Why the current version's private key cannot be used with this KEK, or the key itself. */
function openPrivateKey(kek: KeyEncryptionKey, key: StoredKey, version: StoredVersion): KeyObject {
  if (version.sealedPrivateKey === null) throw new KeyStoreError('KEY_UNUSABLE', `Version ${version.version} of the key ${key.name} has no private key; rotate the key`)
  let der: Buffer
  try {
    der = kek.open(version.sealedPrivateKey, binding(key.name, version.version, version.fingerprint))
  } catch {
    throw new KeyStoreError(
      'KEY_SEALED',
      version.kekId === kek.id
        ? `The private key of ${key.name} version ${version.version} does not open with its key-encryption key: the stored key was changed. Rotate the key`
        : `The private key of ${key.name} version ${version.version} was sealed under another key-encryption key (as after a restore onto a host without the original key file). Restore that file, or rotate the key`,
    )
  }
  try {
    const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })
    if (publicKeyFingerprint(createPublicKey(privateKey)) !== version.fingerprint) throw new Error('mismatch')
    return privateKey
  } catch {
    throw new KeyStoreError('KEY_SEALED', `The private key of ${key.name} version ${version.version} does not match its public key. Rotate the key`)
  } finally {
    der.fill(0)
  }
}

export interface SignRequest {
  name: string
  context: string
  digestSha256: string
  /** Create the key when no key of that name exists. */
  createIfMissing?: boolean
  /** Rotate to a new version when the current private key cannot be opened with this KEK. */
  rotateIfSealed?: boolean
}

/**
 * Signs `signedMessage(name, context, digest)` with the key's current version. The signature is
 * returned only after its audit event was recorded.
 */
export async function signDigest(database: Database, kek: KeyEncryptionKey, request: SignRequest, actor: KeyActor): Promise<SignatureView> {
  const message = signedMessage(request.name, request.context, request.digestSha256)
  let created = false
  let rotated = false
  let rotationReason: string | null = null
  let key = await find(database, request.name)
  if (!key) {
    if (!request.createIfMissing) throw new KeyStoreError('KEY_NOT_FOUND', `There is no key named ${request.name}`)
    try {
      await createKey(database, kek, { name: request.name }, actor)
      created = true
    } catch (error) {
      // Another caller created it meanwhile: use theirs.
      if (!(error instanceof KeyStoreError) || error.code !== 'KEY_EXISTS') throw error
    }
    key = await find(database, request.name)
  }
  if (!key) throw new KeyStoreError('KEY_NOT_FOUND', `There is no key named ${request.name}`)
  if (key.status !== 'active') throw new KeyStoreError('KEY_DISABLED', `The key ${request.name} is disabled and no longer signs`)
  let version = current(key)
  let privateKey: KeyObject | undefined
  try {
    if (!version) throw new KeyStoreError('KEY_UNUSABLE', `The key ${request.name} has no version; rotate it`)
    privateKey = openPrivateKey(kek, key, version)
  } catch (error) {
    if (!request.rotateIfSealed || !(error instanceof KeyStoreError) || (error.code !== 'KEY_SEALED' && error.code !== 'KEY_UNUSABLE')) throw error
    rotationReason = version && version.sealedPrivateKey !== null && version.kekId !== kek.id ? 'key-encryption-key-changed' : 'private-key-unusable'
    await rotateKey(database, kek, request.name, actor, rotationReason)
    rotated = true
    key = await find(database, request.name)
    version = key ? current(key) : undefined
    if (!key || !version) throw new KeyStoreError('KEY_NOT_FOUND', `There is no key named ${request.name}`)
    privateKey = openPrivateKey(kek, key, version)
  }
  const signature = signMessage(null, message, privateKey).toString('base64')
  const signedAt = new Date().toISOString()
  await record(actor, {
    eventType: 'key.signed',
    action: 'sign',
    resourceId: request.name,
    detail: { version: version.version, fingerprint: version.fingerprint, context: request.context, digestSha256: request.digestSha256 },
  })
  const jwk = parseJwk(version.publicKeyJwk)
  return {
    name: key.name,
    version: version.version,
    algorithm: KEY_ALGORITHM,
    format: SIGNATURE_FORMAT,
    context: request.context,
    digestSha256: request.digestSha256,
    fingerprint: version.fingerprint,
    publicKeyJwk: jwk,
    publicKeyPem: pemOf(jwk),
    signature,
    signedAt,
    created,
    rotated,
    rotationReason,
  }
}
