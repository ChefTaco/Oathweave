import { gzipSync, gunzipSync } from 'node:zlib'
import { SignJWT, type JWTPayload, type ProtectedHeaderParameters } from 'jose'
import { OATHWEAVE_MAX_TOKEN_LENGTH } from '@hivemagnus/hive-common/oathweave'
import { ApiError } from '../types/index.js'

// Wire contract shared with HiveCommon's Oathweave verifier.
export const GRANTS_HEADER = 'hive_grants'
const GRANTS_FORMAT = 'gzip-v1'
const MAX_GRANTS_BYTES = 1024 * 1024
// Leave room for the other headers that travel with Authorization.
const ACCESS_TOKEN_BUDGET = OATHWEAVE_MAX_TOKEN_LENGTH - 1024
const critical = { crit: { [GRANTS_HEADER]: true } }

export async function signAccessToken(
  payload: JWTPayload & { roles: string[]; permissions: string[] },
  key: Parameters<SignJWT['sign']>[0],
  kid: string,
): Promise<string> {
  const header = { alg: 'RS256', kid }
  const plain = await new SignJWT(payload).setProtectedHeader(header).sign(key)
  if (plain.length <= ACCESS_TOKEN_BUDGET) return plain

  const { roles, permissions, ...claims } = payload
  const grants = Buffer.from(JSON.stringify({ roles, permissions }))
  if (grants.length <= MAX_GRANTS_BYTES) {
    const packed = await new SignJWT({ ...claims, [GRANTS_HEADER]: gzipSync(grants).toString('base64url') })
      .setProtectedHeader({ ...header, [GRANTS_HEADER]: GRANTS_FORMAT, crit: [GRANTS_HEADER] })
      .sign(key, critical)
    if (packed.length <= ACCESS_TOKEN_BUDGET) return packed
  }
  throw new ApiError(422, 'ACCESS_TOKEN_TOO_LARGE', 'The access token grants exceed the transport size budget')
}

export const accessTokenCriticalHeaders = critical.crit

/** Restore only signed grants, after JWT verification. Mixed representations are invalid. */
export function expandAccessTokenGrants(payload: JWTPayload, header: ProtectedHeaderParameters): JWTPayload {
  const { [GRANTS_HEADER]: packed, ...claims } = payload
  if (packed === undefined && header[GRANTS_HEADER] === undefined) return payload
  if (header[GRANTS_HEADER] !== GRANTS_FORMAT || !header.crit?.includes(GRANTS_HEADER) ||
      typeof packed !== 'string' || !/^[A-Za-z0-9_-]+$/.test(packed) ||
      claims['roles'] !== undefined || claims['permissions'] !== undefined) throw new Error('Invalid compact access-token grants')
  const grants = JSON.parse(gunzipSync(Buffer.from(packed, 'base64url'), { maxOutputLength: MAX_GRANTS_BYTES }).toString('utf8')) as
    { roles?: unknown; permissions?: unknown } | null
  const strings = (items: unknown): items is string[] => Array.isArray(items) && items.every((item) => typeof item === 'string')
  if (!strings(grants?.roles) || !strings(grants?.permissions)) throw new Error('Invalid compact access-token grants')
  return { ...claims, roles: grants.roles, permissions: grants.permissions }
}
