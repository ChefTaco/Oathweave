import { gunzipSync } from 'node:zlib'
import { jwtVerify, type JWTPayload, type ProtectedHeaderParameters } from 'jose'
import { PublicKeyCache } from './cache.js'
import type { IamToken, Principal, IamMiddlewareOptions } from './types.js'

/**
 * Check if a single granted permission matches a required permission.
 * Supports wildcard matching with `*` at segment boundaries (split by `:`).
 *
 * Examples:
 *   `"iam:*"` matches `"iam:users:read"`, `"iam:roles:write"`
 *   `"*"` matches everything
 *   `"iam:users:*"` matches `"iam:users:read"` but not `"iam:roles:read"`
 */
function permissionMatches(granted: string, required: string): boolean {
  if (granted === '*' || granted === required) return true

  const grantedParts = granted.split(':')
  const requiredParts = required.split(':')

  for (let i = 0; i < grantedParts.length; i++) {
    if (grantedParts[i] === '*') return true // wildcard matches remaining
    if (grantedParts[i] !== requiredParts[i]) return false
  }

  // Granted is a prefix only if all segments matched
  return grantedParts.length === requiredParts.length
}

/**
 * The issuer an `IamVerifier` expects when `issuer` is not set. It matches the `JWT_ISSUER`
 * an Oathweave server signs with when left unconfigured (the container image and CLI default).
 */
export const DEFAULT_IAM_ISSUER = 'hive-iam'

const ACTOR_TYPES: readonly string[] = ['USER', 'SERVICE_ACCOUNT', 'SYSTEM', 'AGENT']

class NotAnAccessTokenError extends Error {}

const isStringList = (value: unknown): value is string[] => Array.isArray(value) && value.every((entry) => typeof entry === 'string')

const GRANTS_HEADER = 'hive_grants'
const JWT_CRITICAL_HEADERS = { [GRANTS_HEADER]: true }

function unpackGrants(payload: JWTPayload, header: ProtectedHeaderParameters): JWTPayload {
  const { [GRANTS_HEADER]: packed, ...claims } = payload
  if (packed === undefined && header[GRANTS_HEADER] === undefined) return payload
  const invalid = () => new NotAnAccessTokenError('invalid compact access-token grants')
  if (header[GRANTS_HEADER] !== 'gzip-v1' || !header.crit?.includes(GRANTS_HEADER) ||
      typeof packed !== 'string' || !/^[A-Za-z0-9_-]+$/.test(packed) ||
      claims['roles'] !== undefined || claims['permissions'] !== undefined) throw invalid()
  try {
    const value = JSON.parse(gunzipSync(Buffer.from(packed, 'base64url'), { maxOutputLength: 1024 * 1024 }).toString('utf8')) as
      { roles?: unknown; permissions?: unknown } | null
    if (!isStringList(value?.roles) || !isStringList(value?.permissions)) throw invalid()
    return { ...claims, roles: value.roles, permissions: value.permissions }
  } catch {
    throw invalid()
  }
}


/**
 * The principal of a verified access token. Oathweave signs other JWTs with the same key: the
 * sign-in challenge, the authorization ticket, the browser session cookie (each states a
 * `purpose`) and ID tokens (which carry no actor). None of them is an access token, and none may
 * authenticate a request, so a token is accepted only when it states no purpose and carries the
 * claims every access token has.
 */
function accessTokenPrincipal(payload: Record<string, unknown>): Principal {
  if (payload['purpose'] !== undefined) throw new NotAnAccessTokenError('not an access token')
  const t = payload as unknown as IamToken
  if (
    typeof t.sub !== 'string' || !t.sub ||
    typeof t.actorType !== 'string' || !ACTOR_TYPES.includes(t.actorType) ||
    !isStringList(t.roles) || !isStringList(t.permissions)
  )
    throw new NotAnAccessTokenError('required access-token claims are missing')
  return {
    sub: t.sub,
    actorType: t.actorType as Principal['actorType'],
    email: t.email,
    username: t.username,
    roles: t.roles,
    permissions: t.permissions,
    sessionId: t.sessionId,
    clientId: t.clientId,
  }
}

export class IamVerifier {
  private readonly cache: PublicKeyCache
  private readonly issuer: string
  private readonly audience: string | string[] | undefined

  constructor(opts: IamMiddlewareOptions) {
    this.cache = new PublicKeyCache(opts.publicKeyUrl, opts.cacheTtlMs)
    this.issuer = opts.issuer ?? DEFAULT_IAM_ISSUER
    this.audience = opts.audience
  }

  async verify(token: string): Promise<Principal> {
    const { key } = await this.cache.getKey()
    const options = { issuer: this.issuer, algorithms: ['RS256'], crit: JWT_CRITICAL_HEADERS, ...(this.audience ? { audience: this.audience } : {}) }

    try {
      const { payload, protectedHeader } = await jwtVerify(token, key, options)
      return accessTokenPrincipal(unpackGrants(payload, protectedHeader))
    } catch (err) {
      // A token that verified but is not an access token stays refused: a fresh key changes nothing.
      if (err instanceof NotAnAccessTokenError) throw new Error(`IAM token verification failed: ${err.message}`)
      // Retry once with a fresh public key in case it was rotated
      const { key: freshKey } = await this.cache.refresh()
      try {
        const { payload, protectedHeader } = await jwtVerify(token, freshKey, options)
        return accessTokenPrincipal(unpackGrants(payload, protectedHeader))
      } catch (retryErr) {
        throw new Error(
          `IAM token verification failed: ${retryErr instanceof Error ? retryErr.message : String(retryErr)}`,
        )
      }
    }
  }

  /**
   * Evaluated against this principal's own permissions on every call. Results are
   * never cached by subject: two tokens of one subject can carry different
   * permissions (a client-scoped or down-scoped token, or a changed role).
   */
  hasPermission(principal: Principal, ...required: string[]): boolean {
    return required.every((req) => principal.permissions.some((granted) => permissionMatches(granted, req)))
  }

  hasRole(principal: Principal, ...required: string[]): boolean {
    return required.some((r) => principal.roles.includes(r))
  }
}
