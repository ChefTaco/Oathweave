import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const env = vi.hoisted(() => ({ RELAX_AUTH_LIMITS: false, RATE_LIMIT_WINDOW_MS: 900_000, REDIS_PREFIX: 'fixture' }))
vi.mock('../config/env.js', () => ({ env }))
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { resetFakeRedis } = await import('../test-support/fake-redis.js')
const {
  SIGN_IN_MAX_DELAY_MS,
  clearAccountSignInFailures,
  clearSignInFailures,
  failureThreshold,
  failureWindowMs,
  recordSignInFailure,
  signInDelayMs,
  signInThrottleState,
  unknownAccountKey,
} = await import('./sign-in-throttle.js')

const policy = { lockoutAttempts: 3, lockoutDurationMin: 15 }
const START = new Date('2026-01-01T00:00:00Z').getTime()
const minutes = (count: number) => count * 60_000

beforeEach(() => {
  resetFakeRedis()
  env.RELAX_AUTH_LIMITS = false
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(START)
})
afterEach(() => vi.useRealTimers())

describe('the stored lockout policy', () => {
  it('sets how many failures refuse an address and for how long, within the schema range', () => {
    expect(failureThreshold(policy)).toBe(3)
    expect(failureWindowMs(policy)).toBe(minutes(15))
    expect(failureThreshold({ lockoutAttempts: 0, lockoutDurationMin: 0 })).toBe(1)
    expect(failureWindowMs({ lockoutAttempts: 0, lockoutDurationMin: 0 })).toBe(minutes(1))
    expect(failureWindowMs({ lockoutAttempts: 5, lockoutDurationMin: 99_999 })).toBe(minutes(1440))
  })
})

describe('failed sign-ins', () => {
  it('refuse the address that failed lockoutAttempts times, for that account only', async () => {
    expect(await recordSignInFailure('account-a', '203.0.113.50', policy)).toEqual({ attempts: 1, blockedUntil: undefined })
    expect(await recordSignInFailure('account-a', '203.0.113.50', policy)).toEqual({ attempts: 2, blockedUntil: undefined })
    expect((await signInThrottleState('account-a', '203.0.113.50', policy)).blocked).toBe(false)
    expect(await recordSignInFailure('account-a', '203.0.113.50', policy)).toEqual({ attempts: 3, blockedUntil: new Date(START + minutes(15)) })
    expect((await signInThrottleState('account-a', '203.0.113.50', policy)).blocked).toBe(true)
    // Another address, and another account from the same address, are not refused.
    expect((await signInThrottleState('account-a', '198.51.100.20', policy)).blocked).toBe(false)
    expect((await signInThrottleState('account-b', '203.0.113.50', policy)).blocked).toBe(false)
  })

  it('never refuse the account from an address that did not fail, however many others did', async () => {
    for (let index = 0; index < 60; index++) await recordSignInFailure('account-a', `203.0.113.${index + 1}`, policy)
    const state = await signInThrottleState('account-a', '198.51.100.20', policy)
    expect(state.blocked).toBe(false)
    expect(state.delayMs).toBe(SIGN_IN_MAX_DELAY_MS)
  })

  it('start again from zero when the window has passed', async () => {
    for (let index = 0; index < 3; index++) await recordSignInFailure('account-a', '203.0.113.50', policy)
    vi.setSystemTime(START + minutes(15) - 1)
    expect((await signInThrottleState('account-a', '203.0.113.50', policy)).blocked).toBe(true)
    vi.setSystemTime(START + minutes(15))
    expect(await signInThrottleState('account-a', '203.0.113.50', policy)).toEqual({ blocked: false, delayMs: 0 })
    // The old failures are gone: it takes the full number again, not one more.
    expect(await recordSignInFailure('account-a', '203.0.113.50', policy)).toEqual({ attempts: 1, blockedUntil: undefined })
    expect((await signInThrottleState('account-a', '203.0.113.50', policy)).blocked).toBe(false)
  })

  it('are forgotten for one address by its own success, and for all by an unlock', async () => {
    for (let index = 0; index < 2; index++) await recordSignInFailure('account-a', '203.0.113.50', policy)
    for (let index = 0; index < 3; index++) await recordSignInFailure('account-a', '203.0.113.99', policy)
    await clearSignInFailures('account-a', '203.0.113.50')
    expect(await recordSignInFailure('account-a', '203.0.113.50', policy)).toMatchObject({ attempts: 1 })
    // A success from one address does not lift another address's refusal.
    expect((await signInThrottleState('account-a', '203.0.113.99', policy)).blocked).toBe(true)
    await clearAccountSignInFailures('account-a')
    expect(await signInThrottleState('account-a', '203.0.113.99', policy)).toEqual({ blocked: false, delayMs: 0 })
  })

  it('count an IPv6 /64 network as one address', async () => {
    for (let index = 0; index < 3; index++) await recordSignInFailure('account-a', `2001:db8:1:2::${index + 1}`, policy)
    expect((await signInThrottleState('account-a', '2001:db8:1:2:ffff::9', policy)).blocked).toBe(true)
    expect((await signInThrottleState('account-a', '2001:db8:1:3::1', policy)).blocked).toBe(false)
  })

  it('record and refuse nothing while limits are relaxed', async () => {
    env.RELAX_AUTH_LIMITS = true
    for (let index = 0; index < 10; index++) expect(await recordSignInFailure('account-a', '203.0.113.50', policy)).toEqual({ attempts: 0, blockedUntil: undefined })
    env.RELAX_AUTH_LIMITS = false
    expect(await signInThrottleState('account-a', '203.0.113.50', policy)).toEqual({ blocked: false, delayMs: 0 })
  })
})

describe('the delay after failures from anywhere', () => {
  it('starts at the policy threshold and never exceeds a few seconds', () => {
    expect(signInDelayMs(2, 3)).toBe(0)
    expect(signInDelayMs(3, 3)).toBe(500)
    expect(signInDelayMs(5, 3)).toBe(1500)
    expect(signInDelayMs(10_000, 3)).toBe(SIGN_IN_MAX_DELAY_MS)
    expect(SIGN_IN_MAX_DELAY_MS).toBeLessThanOrEqual(3000)
  })
})

describe('a name no account matches', () => {
  it('gets a stable key that does not carry the name', () => {
    expect(unknownAccountKey(' Nobody ')).toBe(unknownAccountKey('nobody'))
    expect(unknownAccountKey('nobody')).toMatch(/^name:[0-9a-f]{32}$/)
  })
})
