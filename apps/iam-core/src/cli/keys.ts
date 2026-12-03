import { UsageError } from './args.js'

/**
 * `keys` subcommands: the key store from the command line (services/key-store.ts). The suite
 * controller signs through `keys sign`, run inside the container, so it needs no network
 * credential. Every command prints one JSON line and never a private key or the
 * key-encryption key.
 */
export type KeysCommand =
  | { action: 'list'; name?: string }
  | { action: 'create'; name: string; description?: string }
  | { action: 'rotate'; name: string }
  | { action: 'disable'; name: string }
  | { action: 'sign'; name: string; context: string; digestSha256: string; createIfMissing: boolean; rotateIfSealed: boolean }

export interface KeysOptions {
  command: KeysCommand
  envFiles: string[]
  /** Read the key-encryption key from standard input instead of IAM_KEY_STORE_KEK_FILE. */
  kekStdin: boolean
}

export const KEYS_USAGE = 'keys list [--name NAME] | keys create --name NAME [--description TEXT] | keys rotate --name NAME | keys disable --name NAME | keys sign --name NAME --context CONTEXT --digest-sha256 HEX [--create-if-missing] [--rotate-if-sealed]; create, rotate and sign take --kek-stdin'

const VALUE_OPTIONS = ['--name', '--description', '--context', '--digest-sha256', '--env-file'] as const
const FLAG_OPTIONS = ['--kek-stdin', '--create-if-missing', '--rotate-if-sealed'] as const
const ALLOWED: Record<KeysCommand['action'], readonly string[]> = {
  list: ['--name', '--env-file'],
  create: ['--name', '--description', '--env-file', '--kek-stdin'],
  rotate: ['--name', '--env-file', '--kek-stdin'],
  disable: ['--name', '--env-file'],
  sign: ['--name', '--context', '--digest-sha256', '--env-file', '--kek-stdin', '--create-if-missing', '--rotate-if-sealed'],
}

export function parseKeys(args: readonly string[]): KeysOptions {
  const action = args[0]
  if (action !== 'list' && action !== 'create' && action !== 'rotate' && action !== 'disable' && action !== 'sign')
    throw new UsageError(`keys needs one of list, create, rotate, disable, sign (${KEYS_USAGE})`)
  const values = new Map<string, string>()
  const flags = new Set<string>()
  const envFiles: string[] = []
  for (let index = 1; index < args.length; index++) {
    const name = args[index]!
    if (!ALLOWED[action].includes(name)) throw new UsageError(`keys ${action} does not take ${name}`)
    if ((FLAG_OPTIONS as readonly string[]).includes(name)) {
      flags.add(name)
      continue
    }
    if (!(VALUE_OPTIONS as readonly string[]).includes(name)) throw new UsageError(`unknown option ${name}`)
    const value = args[++index]
    if (value === undefined || value === '' || value.startsWith('--')) throw new UsageError(`${name} needs a value`)
    if (name === '--env-file') {
      envFiles.push(value)
      continue
    }
    if (values.has(name)) throw new UsageError(`${name} was given twice`)
    values.set(name, value)
  }
  const required = (name: string): string => {
    const value = values.get(name)
    if (value === undefined) throw new UsageError(`keys ${action} needs ${name}`)
    return value
  }
  const kekStdin = flags.has('--kek-stdin')
  switch (action) {
    case 'list': {
      const name = values.get('--name')
      return { command: { action, ...(name !== undefined ? { name } : {}) }, envFiles, kekStdin }
    }
    case 'create': {
      const description = values.get('--description')
      return { command: { action, name: required('--name'), ...(description !== undefined ? { description } : {}) }, envFiles, kekStdin }
    }
    case 'rotate':
    case 'disable':
      return { command: { action, name: required('--name') }, envFiles, kekStdin }
    case 'sign': {
      const digestSha256 = required('--digest-sha256')
      if (!/^[a-f0-9]{64}$/.test(digestSha256))
        throw new UsageError('--digest-sha256 must be a SHA-256 digest (64 lowercase hexadecimal characters); the signed content itself is never accepted')
      return {
        command: {
          action,
          name: required('--name'),
          context: required('--context'),
          digestSha256,
          createIfMissing: flags.has('--create-if-missing'),
          rotateIfSealed: flags.has('--rotate-if-sealed'),
        },
        envFiles,
        kekStdin,
      }
    }
  }
}

/** Whether a command opens or seals a private key, and therefore needs the key-encryption key. */
export function needsKeyEncryptionKey(command: KeysCommand): boolean {
  return command.action === 'create' || command.action === 'rotate' || command.action === 'sign'
}

/** Standard input to its end, bounded: the key-encryption key is one short line. */
export async function readBounded(stream: AsyncIterable<Buffer | string>, limit = 4096): Promise<Buffer> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of stream) {
    const part = typeof chunk === 'string' ? Buffer.from(chunk, 'latin1') : chunk
    size += part.length
    if (size > limit) throw new UsageError('--kek-stdin read more than a key-encryption key from standard input')
    chunks.push(part)
  }
  return Buffer.concat(chunks)
}

export interface KeysRuntime {
  database: import('../db/generated/index.js').PrismaClient
  /** Loads the key-encryption key; called only by commands that need it. */
  keyEncryptionKey: () => Promise<import('../services/key-store.js').KeyEncryptionKey>
  audit: (event: import('../services/key-store.js').KeyAuditEvent) => Promise<unknown>
}

/**
 * Runs one command. The result is the single JSON line the CLI prints: the key or signature,
 * or `{ error: { code, message } }` with exit code 1 for a refusal the caller can act on.
 */
export async function runKeys(command: KeysCommand, runtime: KeysRuntime): Promise<{ code: number; output: Record<string, unknown> }> {
  const store = await import('../services/key-store.js')
  const actor = { source: 'iam-cli', actorType: 'SYSTEM' as const, audit: runtime.audit }
  try {
    switch (command.action) {
      case 'list':
        return { code: 0, output: { keys: await store.listKeys(runtime.database, command.name) } }
      case 'create':
        return { code: 0, output: { key: await store.createKey(runtime.database, await runtime.keyEncryptionKey(), command, actor) } }
      case 'rotate':
        return { code: 0, output: { key: await store.rotateKey(runtime.database, await runtime.keyEncryptionKey(), command.name, actor) } }
      case 'disable':
        return { code: 0, output: { key: await store.disableKey(runtime.database, command.name, actor) } }
      case 'sign':
        return { code: 0, output: { signature: await store.signDigest(runtime.database, await runtime.keyEncryptionKey(), command, actor) } }
    }
  } catch (error) {
    if (!(error instanceof store.KeyStoreError)) throw error
    return { code: 1, output: { error: { code: error.code, message: error.message } } }
  }
}
