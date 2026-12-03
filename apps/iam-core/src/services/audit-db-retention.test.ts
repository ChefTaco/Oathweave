/** Audit rows leave the identity database after AUDIT_MAX_AGE_DAYS, on a real migrated database. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp({ AUDIT_MAX_AGE_DAYS: '30' })
const { pruneAuditEvents } = await import('./audit-db-retention.js')

const NOW = new Date('2026-06-01T00:00:00Z').getTime()
const DAY = 24 * 60 * 60 * 1000
const row = (daysOld: number, index: number) => ({
  timestamp: new Date(NOW - daysOld * DAY - index),
  eventType: 'api.request',
  category: 'ADMIN',
  action: `GET /api/v1/fixture/${daysOld}/${index}`,
})

beforeEach(async () => {
  await harness.prisma.auditEvent.deleteMany({})
})

describe('audit row retention', () => {
  it('deletes rows older than AUDIT_MAX_AGE_DAYS and keeps the rest', async () => {
    await harness.prisma.auditEvent.createMany({ data: [row(400, 0), row(31, 0), row(29, 0), row(0, 0)] })
    expect(await pruneAuditEvents(NOW)).toBe(2)
    const kept = await harness.prisma.auditEvent.findMany({ orderBy: { timestamp: 'asc' } })
    expect(kept.map((event) => event.action)).toEqual(['GET /api/v1/fixture/29/0', 'GET /api/v1/fixture/0/0'])
    expect(await pruneAuditEvents(NOW)).toBe(0)
  })

  it('takes a bounded number of rows per run, oldest first, and finishes on later runs', async () => {
    await harness.prisma.auditEvent.createMany({ data: Array.from({ length: 25 }, (_, index) => row(60, index)) })
    await harness.prisma.auditEvent.create({ data: row(1, 0) })
    expect(await pruneAuditEvents(NOW, 30, { batch: 5, maxBatches: 2 })).toBe(10)
    expect(await harness.prisma.auditEvent.count()).toBe(16)
    expect(await pruneAuditEvents(NOW, 30, { batch: 5, maxBatches: 10 })).toBe(15)
    expect(await harness.prisma.auditEvent.count()).toBe(1)
  })

  it('prunes nothing when the setting is below one day', async () => {
    await harness.prisma.auditEvent.createMany({ data: [row(400, 0)] })
    expect(await pruneAuditEvents(NOW, 0)).toBe(0)
    expect(await pruneAuditEvents(NOW, Number.NaN)).toBe(0)
    expect(await harness.prisma.auditEvent.count()).toBe(1)
  })
})
