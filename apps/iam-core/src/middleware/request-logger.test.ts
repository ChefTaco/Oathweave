import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../services/audit-service.js', () => ({
  logAuditEvent: vi.fn(),
}))

import { Hono } from 'hono'
import {
  ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE,
  ANONYMOUS_AUDIT_TOTAL_PER_MINUTE,
  accessLoggerMiddleware,
  requestLoggerMiddleware,
  resetAnonymousAuditBudget,
} from './request-logger.js'
import { logAuditEvent } from '../services/audit-service.js'

const mockedLogAuditEvent = vi.mocked(logAuditEvent)

const signedIn = { sub: 'fixture-user', actorType: 'USER', email: 'user@example.com' } as never

/** `identified` stands in for the authentication middleware: it sets the request's principal. */
function createApp(identified = true) {
  const app = new Hono()
  app.use('/api/v1/*', requestLoggerMiddleware)
  if (identified) app.use('/api/v1/*', async (c, next) => { c.set('principal', signedIn); await next() })
  app.get('/api/v1/users', (c) => c.json({ ok: true }))
  app.post('/api/v1/users', (c) => c.json({ ok: true }))
  app.post('/api/v1/tokens/introspect', async (c) => { c.set('clientId', 'fixture-client'); return c.json({ active: false }) })
  app.get('/api/v1/health', (c) => c.json({ status: 'ok' }))
  return app
}
const from = (address: string) => ({ incoming: { socket: { remoteAddress: address } } })

describe('requestLoggerMiddleware', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    resetAnonymousAuditBudget()
  })

  it('writes no audit row for a read by a caller nobody identified', async () => {
    const app = createApp(false)
    for (let index = 0; index < 50; index++) {
      expect((await app.request('/api/v1/users', {}, from('203.0.113.50'))).status).toBe(200)
      expect((await app.request('/api/v1/nothing-here', {}, from('203.0.113.50'))).status).toBe(404)
    }
    expect(mockedLogAuditEvent).not.toHaveBeenCalled()
  })

  it('caps the rows anonymous writes add, per address and in total', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-01-01T00:00:30Z'))
    try {
      const app = createApp(false)
      const write = (address: string) => app.request('/api/v1/users', { method: 'POST' }, from(address))
      for (let index = 0; index < ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 3; index++) await write('203.0.113.50')
      expect(mockedLogAuditEvent).toHaveBeenCalledTimes(ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE)
      // Another address still has its own budget; every address of one IPv6 /64 shares one.
      await write('198.51.100.20')
      expect(mockedLogAuditEvent).toHaveBeenCalledTimes(ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE + 1)
      for (let index = 0; index < ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 3; index++) await write(`2001:db8:1:2::${(index + 1).toString(16)}`)
      expect(mockedLogAuditEvent).toHaveBeenCalledTimes(ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 2 + 1)
      // Many addresses together stop at the total.
      for (let index = 0; index < ANONYMOUS_AUDIT_TOTAL_PER_MINUTE * 2; index++) await write(`192.0.2.${index % 250}`)
      expect(mockedLogAuditEvent).toHaveBeenCalledTimes(ANONYMOUS_AUDIT_TOTAL_PER_MINUTE)
    } finally {
      vi.useRealTimers()
    }
  })

  it('still records every request of an identified user or client', async () => {
    const app = createApp(true)
    for (let index = 0; index < ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 2; index++) await app.request('/api/v1/users', {}, from('203.0.113.50'))
    expect(mockedLogAuditEvent).toHaveBeenCalledTimes(ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 2)
    mockedLogAuditEvent.mockClear()
    const machine = createApp(false)
    for (let index = 0; index < ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 2; index++) await machine.request('/api/v1/tokens/introspect', { method: 'POST' }, from('203.0.113.50'))
    expect(mockedLogAuditEvent).toHaveBeenCalledTimes(ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE * 2)
  })

  it('records propagated Hive request IDs in audit details', async () => {
    const app = createApp()
    const response = await app.request('/api/v1/users', {
      headers: { 'x-hive-request-id': 'req-hive-123' },
    })

    expect(response.status).toBe(200)
    expect(mockedLogAuditEvent).toHaveBeenCalledTimes(1)
    expect(mockedLogAuditEvent).toHaveBeenCalledWith(expect.objectContaining({
      eventType: 'api.request',
      detail: expect.objectContaining({
        requestId: 'req-hive-123',
        method: 'GET',
        path: '/api/v1/users',
        status: 200,
      }),
    }))
  })

  it('skips health route audit noise', async () => {
    const app = createApp()
    const response = await app.request('/api/v1/health', {
      headers: { 'x-hive-request-id': 'req-health-123' },
    })

    expect(response.status).toBe(200)
    expect(mockedLogAuditEvent).not.toHaveBeenCalled()
  })

  it('logs access outcomes without OAuth parameters or request credentials', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {})
    try {
      const app = new Hono()
      app.use('*', accessLoggerMiddleware)
      app.get('/callback', (c) => c.json({ ok: true }))
      await app.request('/callback?code=dummy-code&state=dummy-state&token=dummy-token', {
        headers: { authorization: 'Bearer dummy-bearer', cookie: 'session=dummy-cookie' },
      })
      expect(log).toHaveBeenCalledTimes(1)
      expect(JSON.parse(log.mock.calls[0]![0])).toMatchObject({ method: 'GET', path: '/callback', status: 200 })
      expect(JSON.stringify(log.mock.calls)).not.toMatch(/dummy-|code=|state=|token=/)
    } finally {
      log.mockRestore()
    }
  })
})
