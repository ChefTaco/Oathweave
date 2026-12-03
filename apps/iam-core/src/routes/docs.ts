import { Hono } from 'hono'
import { swaggerUI } from '@hono/swagger-ui'
import { buildOpenApiSpec } from '../openapi/spec.js'
import { env } from '../config/env.js'

export const docsRouter = new Hono()

let cachedSpec: ReturnType<typeof buildOpenApiSpec> | null = null
function getSpec() {
  if (!cachedSpec) cachedSpec = buildOpenApiSpec()
  return cachedSpec
}

/**
 * The API browser page loads its script and stylesheet from a public CDN, and it is served from
 * the identity origin. In production it is therefore off unless `IAM_API_DOCS_UI=true` asks for
 * it; the OpenAPI document itself (plain JSON, no script) is always served. When the page is on,
 * the CDN bundle is pinned to one version and a content security policy keeps the page to that
 * CDN and to this server.
 */
export const SWAGGER_UI_VERSION = '5.17.14'
const DOCS_CSP = [
  "default-src 'none'",
  "script-src https://cdn.jsdelivr.net 'unsafe-inline'",
  "style-src https://cdn.jsdelivr.net 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ')

export function docsUiEnabled(): boolean {
  return env.IAM_API_DOCS_UI ?? env.NODE_ENV !== 'production'
}


docsRouter.get('/openapi.json', (c) => c.json(getSpec()))
docsRouter.get('/', async (c, next) => {
  if (!docsUiEnabled())
    return c.json({ error: 'NOT_FOUND', message: 'The API browser is off on this server. The OpenAPI document is at /api/docs/openapi.json.' }, 404)
  c.header('Content-Security-Policy', DOCS_CSP)
  // Built per request: the helper removes `version` from the options it was given once it has
  // rendered, so a shared instance would serve the unpinned bundle from the second request on.
  return swaggerUI({ url: '/api/docs/openapi.json', version: SWAGGER_UI_VERSION })(c, next)
})
