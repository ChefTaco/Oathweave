// Side-effect free: the auth middleware loads it before any configuration-dependent module.
import type { Principal } from '../types/index.js'

export const ROUTER_PROXY_CLIENT_ID = 'hive-router'
export const MAX_OPERATOR_HEADER_BYTES = 2048
const MAX_OPERATOR_FIELD_LENGTH = 200

/** True only for the Router's own client-credentials token (subject and client are both the Router). */
export function isRouterProxyPrincipal(principal: Pick<Principal, 'sub' | 'clientId' | 'actorType'>): boolean {
  return principal.actorType === 'SERVICE_ACCOUNT' && principal.sub === ROUTER_PROXY_CLIENT_ID && principal.clientId === ROUTER_PROXY_CLIENT_ID
}

/**
 * True for a token the Router obtained for a console operator by token exchange (RFC 8693): the
 * subject is the person, the Router is the client it was issued to and the actor on record. Only
 * the token endpoint mints these, from the person's own token and the Router's secret.
 */
export function isRouterDelegatedPrincipal(principal: Pick<Principal, 'clientId' | 'actorType' | 'act'>): boolean {
  return principal.actorType === 'USER' && principal.clientId === ROUTER_PROXY_CLIENT_ID && principal.act !== undefined
}

/**
 * What the Router says about the console operator behind a request made with its own token. The
 * Router writes this header itself, so it is a claim for the audit trail and never a source of
 * authority: the request is authorized with the client's own permissions (privilege-guard.ts).
 */
export interface RouterOperatorClaim {
  readonly id: string
  readonly authMode?: 'os' | 'iam-oidc'
  readonly iamSubject?: string
  readonly sessionId?: string
}

function field(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_OPERATOR_FIELD_LENGTH ? value : undefined
}

/** The operator the Router's `x-hive-operator` header names, or null when it names none. */
export function parseRouterOperatorClaim(raw: string | undefined): RouterOperatorClaim | null {
  if (!raw || raw.length > MAX_OPERATOR_HEADER_BYTES) return null
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (!value || typeof value !== 'object') return null
  const record = value as Record<string, unknown>
  const id = field(record['id'])
  if (!id) return null
  const authMode = record['authMode'] === 'os' || record['authMode'] === 'iam-oidc' ? record['authMode'] : undefined
  const iamSubject = field(record['iamSubject'])
  const sessionId = field(record['sessionId'])
  return { id, ...(authMode ? { authMode } : {}), ...(iamSubject ? { iamSubject } : {}), ...(sessionId ? { sessionId } : {}) }
}

/**
 * True when the Router's `x-hive-operator` header names the console operator behind a request.
 * A write made with the Router's own token must carry this, so the audit trail can say who the
 * Router was working for; without it the token is read-only (see middleware/auth.ts). The Router
 * sets the header from its console session and strips any copy a caller sent.
 */
export function routerOperatorAttributed(raw: string | undefined): boolean {
  return parseRouterOperatorClaim(raw) !== null
}

/**
 * IAM_LEGACY_ROUTER_OPERATOR_HEADER=true: the deprecated behaviour of releases before token
 * exchange carried the operator, where the header decided who was acting. Read on each call so
 * this module stays free of configuration imports.
 */
export function legacyRouterOperatorHeader(): boolean {
  return process.env['IAM_LEGACY_ROUTER_OPERATOR_HEADER'] === 'true'
}
