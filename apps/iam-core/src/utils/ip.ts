import type { Context } from 'hono'
import { getConnInfo } from '@hono/node-server/conninfo'
import { normalizeIpAddress, resolveClientAddress, trustedProxies, type TrustedProxies } from '@hivemagnus/hive-common/rate-limit'

function remoteAddress(c: Context): string | undefined {
  try {
    return getConnInfo(c).remote?.address;
  } catch {
    return undefined;
  }
}

/** A `TRUSTED_PROXY_IPS` entry left out of the trusted set, and why. */
export interface IgnoredTrustedProxy {
  readonly entry: string
  readonly reason: string
}

/**
 * The `TRUSTED_PROXY_IPS` entries as a HiveCommon `trustedProxies()` set: exact addresses, CIDR
 * ranges, IPv4 wildcards such as `10.*.*.*` and the presets `loopback`, `private` and `linklocal`.
 * An empty list trusts no proxy.
 *
 * Entries are checked one at a time and an unusable one is left out (reported in `ignored`, which
 * the server logs) instead of stopping the server, as Oathweave has always run with them:
 * - an entry HiveCommon refuses: `10.*`, `010.*.*.*`, a wildcard with a prefix length,
 *   `10.0.0.0/33`, a host name. Oathweave matched none of these against any address. A CIDR
 *   prefix written loosely (`10.0.0.0/8x`) used to be read as its leading digits and is now left
 *   out too;
 * - a range written as an IPv4-mapped IPv6 network (`::ffff:10.0.0.0/8`), which HiveCommon refuses
 *   as ambiguous: write the IPv4 range instead.
 * IPv6 ranges, `::/0` included, are kept: they are matched against IPv6 peers only, as before.
 */
export function parseTrustedProxyIps(entries: readonly string[]): { trusted: TrustedProxies; ignored: IgnoredTrustedProxy[] } {
  const kept: string[] = []
  const ignored: IgnoredTrustedProxy[] = []
  for (const entry of entries) {
    try {
      trustedProxies([entry])
    } catch (error) {
      const mapped = error instanceof Error && /IPv4 form/.test(error.message)
      ignored.push({ entry, reason: mapped ? 'an IPv4-mapped range; write it in IPv4 form (for example 10.0.0.0/8)' : 'not an address, CIDR range, IPv4 wildcard (four parts) or preset; it never matched' })
      continue
    }
    kept.push(entry)
  }
  return { trusted: trustedProxies(kept), ignored }
}

let parsed: { key: string; trusted: TrustedProxies } | undefined

/** The trusted set for these entries, parsed once per distinct list; ignored entries are logged then. */
function trustedFor(entries: readonly string[]): TrustedProxies {
  const key = entries.join(',')
  if (parsed?.key !== key) {
    const { trusted, ignored } = parseTrustedProxyIps(entries)
    for (const { entry, reason } of ignored) console.warn(`TRUSTED_PROXY_IPS: ignoring ${JSON.stringify(entry)}: ${reason}`)
    parsed = { key, trusted }
  }
  return parsed.trusted
}

/** Parse `TRUSTED_PROXY_IPS` now, so an ignored entry is logged at startup rather than on the first request. */
export function checkTrustedProxyConfig(): void {
  trustedFor(trustedProxyList())
}

/**
 * The client address of a request, decided by HiveCommon `resolveClientAddress()`.
 *
 * Forwarding headers count only when the socket peer is a trusted proxy. Each proxy appends the
 * address it received the request from, so the rightmost `X-Forwarded-For` entry is the only one
 * the nearest proxy vouches for and everything to its left is whatever that proxy was sent. The
 * list is therefore read from the right: trusted proxies are skipped and the first address that is
 * not one is the client. Entries further left were supplied by that client and are never used. A
 * leftmost-entry rule would let any caller choose its own address by sending the header itself.
 *
 * When every entry is a trusted proxy the request started inside the proxy tier, and the leftmost
 * entry is its origin. An entry that is not an IP address ends the walk at the proxy that reported
 * it; empty entries are skipped. Addresses are normalised (an IPv4-mapped IPv6 peer is its IPv4
 * address, IPv6 is lowercase and compressed).
 *
 * `X-Real-IP` is not read unless `trustRealIp` is set (`TRUST_X_REAL_IP=true`), and then only
 * when a trusted proxy sent no `X-Forwarded-For` at all. Most proxies pass a client's own
 * `X-Real-IP` through unless they are configured to overwrite it, so reading it by default would
 * let a caller behind such a proxy choose its own address.
 */
export function resolveClientIp(
  headers: { forwarded?: string | undefined; realIp?: string | undefined },
  remote: string | undefined,
  trustedProxies: readonly string[],
  options: { trustRealIp?: boolean } = {},
): string {
  const trusted = trustedFor(trustedProxies)
  // Oathweave has always skipped empty entries (`a, , b`); HiveCommon would stop at them.
  const forwardedFor = (headers.forwarded ?? '').split(',').map((entry) => entry.trim()).filter(Boolean).join(',')
  const client = resolveClientAddress({ peer: remote, forwardedFor, trusted })
  if (client.decision === 'proxy_without_forwarding' && headers.realIp !== undefined) {
    if (options.trustRealIp) return normalizeIpAddress(headers.realIp) ?? client.address
    warnOnce('real-ip', 'A trusted proxy sent X-Real-IP without X-Forwarded-For. X-Real-IP is not read unless TRUST_X_REAL_IP=true, so its clients are all seen as the proxy. Have the proxy send X-Forwarded-For, or set TRUST_X_REAL_IP=true if the proxy always overwrites X-Real-IP.')
  }
  if (client.decision === 'direct' && trustedProxies.length === 0 && (forwardedFor !== '' || headers.realIp !== undefined) && PRIVATE_PEERS.has(client.address)) {
    warnOnce('untrusted-proxy', `A request from ${client.address} carried a forwarding header, but TRUSTED_PROXY_IPS is empty, so the header was ignored. If that address is your reverse proxy, every client behind it shares one address for rate limits, allowlists and the audit trail: set TRUSTED_PROXY_IPS to the proxy's address.`)
  }
  return client.address
}

/** Peers that are plausibly a reverse proxy on the same host or network. */
const PRIVATE_PEERS = trustedProxies(['loopback', 'private', 'linklocal'])

const warned = new Set<string>()
function warnOnce(key: string, message: string): void {
  if (warned.has(key)) return
  warned.add(key)
  console.warn(`[client-address] ${message}`)
}

/** For tests: let the one-time warnings be given again. */
export function resetClientAddressWarnings(): void {
  warned.clear()
}

/** Whether `X-Real-IP` from a trusted proxy is read. Off unless `TRUST_X_REAL_IP=true`. */
export function trustRealIpHeader(raw: string | undefined = process.env['TRUST_X_REAL_IP']): boolean {
  return raw === 'true'
}

/** The configured trusted proxies: exact addresses, CIDR ranges, IPv4 wildcards or presets, comma-separated. */
export function trustedProxyList(raw: string | undefined = process.env['TRUSTED_PROXY_IPS']): string[] {
  return (raw ?? '').split(',').map((entry) => entry.trim()).filter(Boolean)
}

/**
 * Extracts the real client IP from a Hono request context,
 * honouring proxy headers only from the proxies in `TRUSTED_PROXY_IPS` and
 * falling back to the connection's remote address.
 */
export function getClientIp(c: Context): string {
  return resolveClientIp(
    { forwarded: c.req.header('x-forwarded-for'), realIp: c.req.header('x-real-ip') },
    remoteAddress(c),
    trustedProxyList(),
    { trustRealIp: trustRealIpHeader() },
  )
}
