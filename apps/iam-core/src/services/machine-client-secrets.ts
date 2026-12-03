import { z } from 'zod'
import type { ClientPolicy } from './client-policy-schema.js'
import { TOKEN_EXCHANGE_GRANT } from './token-exchange-policy.js'

/**
 * Declarative machine clients. IAM_MACHINE_CLIENT_POLICIES says what a client
 * may receive; IAM_MACHINE_CLIENT_SECRETS supplies the secret of each client the
 * installation itself owns, so a product-to-product credential exists and stays
 * valid without anyone registering or rotating it by hand.
 *
 * The configuration owns such a client's grant types too. It is a
 * client_credentials client, and it also holds the token-exchange grant for
 * exactly as long as IAM_TOKEN_EXCHANGE_POLICIES has an entry under its ID: each
 * start gives the grant to a managed client that has an entry and takes it from
 * one that has none, so the stored record says what the client can do and no
 * grant outlives its policy.
 */
const clientId = z.string().regex(/^[a-zA-Z0-9_-]{1,100}$/)
const secret = z
  .string()
  .min(32)
  .max(512)
  .regex(/^[\x21-\x7e]+$/)
const secretsSchema = z.record(clientId, secret)

export const MANAGED_CLIENT_DESCRIPTION =
  'Machine client managed by IAM_MACHINE_CLIENT_SECRETS'

const CLIENT_CREDENTIALS_GRANT = 'client_credentials'

/** The grant types of a managed client: fixed, but for the token-exchange grant its policy entry brings. */
export function managedGrantTypes(tokenExchange: boolean): string[] {
  return tokenExchange ? [CLIENT_CREDENTIALS_GRANT, TOKEN_EXCHANGE_GRANT] : [CLIENT_CREDENTIALS_GRANT]
}

/** Never echoes a supplied value: errors name only the client ID. */
export function parseMachineClientSecrets(
  raw: string | undefined,
  policies: Readonly<Record<string, ClientPolicy>>,
): Readonly<Record<string, string>> {
  if (raw === undefined || raw.trim() === '') return Object.freeze({})
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error('IAM_MACHINE_CLIENT_SECRETS must be a JSON object')
  }
  const result = secretsSchema.safeParse(parsed)
  if (!result.success)
    throw new Error(
      'IAM_MACHINE_CLIENT_SECRETS must map client IDs to secrets of 32 to 512 printable characters',
    )
  for (const id of Object.keys(result.data)) {
    if (!policies[id])
      throw new Error(
        `IAM_MACHINE_CLIENT_SECRETS names ${id}, which has no IAM_MACHINE_CLIENT_POLICIES entry`,
      )
  }
  return Object.freeze(result.data)
}

export interface ManagedClientRecord {
  id: string
  name: string
  clientType: string
  grantTypes: string
  redirectUris: string
  secretHash: string | null
  active: boolean
}

export interface ManagedClientStore {
  findById(id: string): Promise<ManagedClientRecord | null>
  findByName(name: string): Promise<{ id: string } | null>
  create(input: { id: string; secretHash: string; grantTypes: string[] }): Promise<void>
  updateSecretHash(id: string, secretHash: string): Promise<void>
  updateGrantTypes(id: string, grantTypes: string[]): Promise<void>
}

export interface SecretHasher {
  hash(secret: string): Promise<string>
  verify(hash: string, secret: string): Promise<boolean>
}

export type ReconcileOutcome =
  | 'created'
  | 'secret-provisioned'
  | 'secret-updated'
  | 'unchanged'

export interface ReconcileResult {
  id: string
  outcome: ReconcileOutcome
  active: boolean
  /** Set only when this run changed the client's token-exchange grant. */
  tokenExchange?: 'granted' | 'withdrawn'
}

function jsonList(value: string): unknown {
  try {
    return JSON.parse(value)
  } catch {
    return null
  }
}

/** A managed client can only ever be a confidential client without redirect
 * URIs whose grants are client_credentials alone, or client_credentials with
 * the token-exchange grant this module itself gives and takes. Anything else
 * under the same ID or name is a different registration, which is never
 * converted or overwritten. Returns whether the record holds the exchange grant. */
function assertManageable(record: ManagedClientRecord): boolean {
  const grants = jsonList(record.grantTypes)
  const redirects = jsonList(record.redirectUris)
  const exchange = Array.isArray(grants) && grants.length === 2 && grants.includes(TOKEN_EXCHANGE_GRANT)
  if (
    record.id !== record.name ||
    record.clientType !== 'confidential' ||
    !Array.isArray(grants) ||
    grants.length !== (exchange ? 2 : 1) ||
    !grants.includes(CLIENT_CREDENTIALS_GRANT) ||
    !Array.isArray(redirects) ||
    redirects.length !== 0
  )
    throw new Error(
      `Client ${record.id} exists but is not a confidential client_credentials client without redirect URIs or other grants; it will not be managed by IAM_MACHINE_CLIENT_SECRETS`,
    )
  return exchange
}

/**
 * Creates each configured client once and keeps its stored secret equal to the
 * configured one. The configuration is the rotation owner: changing a secret
 * there and restarting rotates it. An administrator's deactivation is kept.
 *
 * `exchangeClients` are the client IDs with an IAM_TOKEN_EXCHANGE_POLICIES
 * entry. A managed client among them holds the token-exchange grant after this
 * run, and every other managed client does not.
 */
export async function reconcileMachineClients(
  secrets: Readonly<Record<string, string>>,
  store: ManagedClientStore,
  hasher: SecretHasher,
  exchangeClients: ReadonlySet<string> = new Set(),
): Promise<ReconcileResult[]> {
  const results: ReconcileResult[] = []
  for (const [id, value] of Object.entries(secrets)) {
    const exchange = exchangeClients.has(id)
    const existing = await store.findById(id)
    if (!existing) {
      if (await store.findByName(id))
        throw new Error(
          `Another client is already named ${id}; it will not be managed by IAM_MACHINE_CLIENT_SECRETS`,
        )
      await store.create({ id, secretHash: await hasher.hash(value), grantTypes: managedGrantTypes(exchange) })
      results.push({ id, outcome: 'created', active: true, ...(exchange ? { tokenExchange: 'granted' as const } : {}) })
      continue
    }
    const held = assertManageable(existing)
    let outcome: ReconcileOutcome = 'unchanged'
    if (!existing.secretHash) {
      await store.updateSecretHash(id, await hasher.hash(value))
      outcome = 'secret-provisioned'
    } else if (!(await hasher.verify(existing.secretHash, value))) {
      await store.updateSecretHash(id, await hasher.hash(value))
      outcome = 'secret-updated'
    }
    if (held !== exchange) await store.updateGrantTypes(id, managedGrantTypes(exchange))
    results.push({
      id,
      outcome,
      active: existing.active,
      ...(held !== exchange ? { tokenExchange: exchange ? ('granted' as const) : ('withdrawn' as const) } : {}),
    })
  }
  return results
}
