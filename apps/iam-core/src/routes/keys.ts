import { Hono } from 'hono'
import { prisma } from '../db/client.js'
import { authMiddleware } from '../middleware/auth.js'
import { requirePermission } from '../middleware/rbac.js'
import { KEY_NAME_PATTERN, listKeys } from '../services/key-store.js'
import { ApiError } from '../types/index.js'

/**
 * The key store over the API: read-only. `GET /api/v1/keys` and `GET /api/v1/keys/:name` list
 * signing keys with every version's public key (JWK and PEM) and fingerprint, for callers with
 * `iam:keys:read`. Nothing here creates, rotates, disables or signs, and no response carries
 * private material: those operations are the `keys` commands of the CLI on the server itself.
 */
export const KEYS_READ_PERMISSION = 'iam:keys:read'

export const keysRouter = new Hono()

keysRouter.use('*', authMiddleware, requirePermission(KEYS_READ_PERMISSION))

keysRouter.get('/', async (c) => {
  c.header('Cache-Control', 'no-store')
  return c.json({ keys: await listKeys(prisma) })
})

keysRouter.get('/:name', async (c) => {
  const name = c.req.param('name')
  const [key] = KEY_NAME_PATTERN.test(name) ? await listKeys(prisma, name) : []
  if (!key) throw new ApiError(404, 'NOT_FOUND', 'Key not found')
  c.header('Cache-Control', 'no-store')
  return c.json({ key })
})
