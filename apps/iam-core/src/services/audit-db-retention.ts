import { prisma } from '../db/client.js'
import { env } from '../config/env.js'

/**
 * Retention for the `audit_events` table. The daily JSONL files are the primary audit store and
 * are pruned after `AUDIT_MAX_AGE_DAYS`; the table is the queryable copy in the identity
 * database and follows the same setting, so it cannot grow for ever next to users and sessions.
 *
 * Rows go in batches, so a first run over a long history never holds the database's one writer
 * for long; what is left is taken by the next hourly run. A setting below one day prunes nothing
 * from the table.
 */
export const AUDIT_PRUNE_BATCH = 2000
export const AUDIT_PRUNE_MAX_BATCHES = 50

export async function pruneAuditEvents(
  now: number = Date.now(),
  maxAgeDays: number = env.AUDIT_MAX_AGE_DAYS,
  limits: { batch?: number; maxBatches?: number } = {},
): Promise<number> {
  if (!Number.isFinite(maxAgeDays) || maxAgeDays < 1) return 0
  const cutoff = new Date(now - maxAgeDays * 24 * 60 * 60 * 1000)
  const batch = limits.batch ?? AUDIT_PRUNE_BATCH
  const maxBatches = limits.maxBatches ?? AUDIT_PRUNE_MAX_BATCHES
  let deleted = 0
  for (let round = 0; round < maxBatches; round++) {
    const rows = await prisma.auditEvent.findMany({
      where: { timestamp: { lt: cutoff } },
      select: { id: true },
      orderBy: { timestamp: 'asc' },
      take: batch,
    })
    if (rows.length === 0) break
    const { count } = await prisma.auditEvent.deleteMany({ where: { id: { in: rows.map((row) => row.id) } } })
    deleted += count
    if (rows.length < batch) break
  }
  return deleted
}
