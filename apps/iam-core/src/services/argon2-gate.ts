import argon2 from 'argon2'
import { ApiError } from '../types/index.js'

/**
 * One gate for every argon2 computation a request can cause (passwords, client secrets, API keys,
 * recovery codes). Each computation holds about 64 MiB and a worker thread for its whole run, so
 * without a ceiling a burst of requests decides how much memory and CPU the identity service
 * spends at once.
 *
 * At most `ARGON2_MAX_CONCURRENCY` computations run at a time. Further ones wait in order, up to
 * `ARGON2_MAX_QUEUE`; past that the request is refused with 503 instead of being queued without
 * limit. A refusal says nothing about the credential and is never counted as a failed attempt.
 */
export const DEFAULT_ARGON2_MAX_CONCURRENCY = 4
export const DEFAULT_ARGON2_MAX_QUEUE = 64

let running = 0
const waiting: (() => void)[] = []

/** Read from the process environment (validated at startup by the environment schema), so this
 * module can be loaded by scripts that never parse the server configuration. */
function ceiling(name: 'ARGON2_MAX_CONCURRENCY' | 'ARGON2_MAX_QUEUE', fallback: number): number {
  const value = Number(process.env[name])
  return Number.isInteger(value) && value > 0 ? value : fallback
}

export function argon2GateState(): { running: number; waiting: number } {
  return { running, waiting: waiting.length }
}

export async function withArgon2Slot<T>(work: () => Promise<T>): Promise<T> {
  if (running >= ceiling('ARGON2_MAX_CONCURRENCY', DEFAULT_ARGON2_MAX_CONCURRENCY)) {
    if (waiting.length >= ceiling('ARGON2_MAX_QUEUE', DEFAULT_ARGON2_MAX_QUEUE))
      throw new ApiError(503, 'SERVER_BUSY', 'The server is busy. Please try again shortly.')
    // The finishing computation hands its slot over, so `running` already counts this one.
    await new Promise<void>((resolve) => waiting.push(resolve))
  } else {
    running++
  }
  try {
    return await work()
  } finally {
    const next = waiting.shift()
    if (next) next()
    else running--
  }
}

export function gatedArgon2Verify(hash: string, plain: string, options?: argon2.Options): Promise<boolean> {
  return withArgon2Slot(() => argon2.verify(hash, plain, options))
}

export function gatedArgon2Hash(plain: string, options: argon2.Options): Promise<string> {
  return withArgon2Slot(() => argon2.hash(plain, options))
}
