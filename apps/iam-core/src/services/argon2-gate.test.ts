import { afterEach, describe, expect, it } from 'vitest'
import { argon2GateState, withArgon2Slot } from './argon2-gate.js'

function deferred() {
  let release!: () => void
  const done = new Promise<void>((resolve) => { release = resolve })
  return { done, release }
}
const settle = () => new Promise((resolve) => setImmediate(resolve))

afterEach(() => {
  delete process.env['ARGON2_MAX_CONCURRENCY']
  delete process.env['ARGON2_MAX_QUEUE']
})

describe('the argon2 gate', () => {
  it('runs at most ARGON2_MAX_CONCURRENCY computations at once and the rest in order', async () => {
    process.env['ARGON2_MAX_CONCURRENCY'] = '2'
    const gates = [deferred(), deferred(), deferred(), deferred()]
    const started: number[] = []
    let peak = 0
    let active = 0
    const runs = gates.map((gate, index) => withArgon2Slot(async () => {
      started.push(index)
      peak = Math.max(peak, ++active)
      await gate.done
      active--
      return index
    }))
    await settle()
    expect(started).toEqual([0, 1])
    expect(argon2GateState()).toEqual({ running: 2, waiting: 2 })
    gates[0]!.release()
    await settle()
    expect(started).toEqual([0, 1, 2])
    for (const gate of gates) gate.release()
    expect(await Promise.all(runs)).toEqual([0, 1, 2, 3])
    expect(peak).toBe(2)
    expect(argon2GateState()).toEqual({ running: 0, waiting: 0 })
  })

  it('refuses with 503 once the waiting line is full, and recovers', async () => {
    process.env['ARGON2_MAX_CONCURRENCY'] = '1'
    process.env['ARGON2_MAX_QUEUE'] = '1'
    const first = deferred()
    const running = withArgon2Slot(() => first.done)
    const queued = withArgon2Slot(async () => 'queued')
    await settle()
    await expect(withArgon2Slot(async () => 'never')).rejects.toMatchObject({ status: 503, code: 'SERVER_BUSY' })
    first.release()
    await running
    expect(await queued).toBe('queued')
    expect(await withArgon2Slot(async () => 'after')).toBe('after')
    expect(argon2GateState()).toEqual({ running: 0, waiting: 0 })
  })

  it('frees its slot when the computation throws', async () => {
    process.env['ARGON2_MAX_CONCURRENCY'] = '1'
    await expect(withArgon2Slot(async () => { throw new Error('fixture failure') })).rejects.toThrow('fixture failure')
    expect(argon2GateState()).toEqual({ running: 0, waiting: 0 })
    expect(await withArgon2Slot(async () => 1)).toBe(1)
  })
})
