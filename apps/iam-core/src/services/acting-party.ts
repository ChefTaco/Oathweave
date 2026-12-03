/**
 * Who a request acts through, for the audit trail. A delegated (token-exchange) token names the
 * party acting for its subject in `act`; the Router's own client token comes with the console
 * operator the Router says it is working for. The auth middleware records either for the rest of
 * the request, and every audit event written while it runs carries it (audit-service.ts), so an
 * event names the person and the actor without each route repeating it.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { AuditEventInput, Principal } from '../types/index.js'
import { isRouterProxyPrincipal, parseRouterOperatorClaim, ROUTER_PROXY_CLIENT_ID } from './router-operator.js'

export interface ActingParty {
  /** The client the request's token was issued to. */
  readonly clientId: string
  /** Merged into the event's `detail`: `act` (the actor chain) or `operator` (the Router's claim). */
  readonly detail: Readonly<Record<string, unknown>>
}

const storage = new AsyncLocalStorage<ActingParty>()

/** The acting party of an authenticated request, or undefined when the caller acts for itself. */
export function actingPartyOf(principal: Principal, operatorHeader: string | undefined): ActingParty | undefined {
  if (principal.act !== undefined && principal.clientId) return { clientId: principal.clientId, detail: { act: principal.act } }
  if (!isRouterProxyPrincipal(principal)) return undefined
  const claim = parseRouterOperatorClaim(operatorHeader)
  // `claimedBy` says where the name comes from: the Router wrote it, Oathweave did not verify it.
  return claim ? { clientId: ROUTER_PROXY_CLIENT_ID, detail: { operator: { claimedBy: ROUTER_PROXY_CLIENT_ID, ...claim } } } : undefined
}

export function runWithActingParty<T>(party: ActingParty | undefined, run: () => T): T {
  return party ? storage.run(party, run) : run()
}

/** `event` with the acting party added. The party comes from the verified request, so it wins over the event's own detail. */
export function withActingParty(event: AuditEventInput, party: ActingParty | undefined = storage.getStore()): AuditEventInput {
  if (!party) return event
  return { ...event, clientId: event.clientId ?? party.clientId, detail: { ...event.detail, ...party.detail } }
}
