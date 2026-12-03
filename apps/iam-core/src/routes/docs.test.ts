import { beforeEach, describe, expect, it, vi } from 'vitest'

const env = vi.hoisted(() => ({ NODE_ENV: 'production' as string, IAM_API_DOCS_UI: undefined as boolean | undefined, JWT_ISSUER: 'https://identity.example.com' }))
vi.mock('../config/env.js', () => ({ env }))
vi.mock('../openapi/spec.js', () => ({ buildOpenApiSpec: () => ({ openapi: '3.1.0', info: { title: 'fixture' } }) }))

const { docsRouter, SWAGGER_UI_VERSION } = await import('./docs.js')
const { envSchema } = await import('../config/env-schema.js')

beforeEach(() => {
  env.NODE_ENV = 'production'
  env.IAM_API_DOCS_UI = undefined
})

describe('the API browser page', () => {
  it('is off in production, and the OpenAPI document is still served', async () => {
    const page = await docsRouter.request('/')
    expect(page.status).toBe(404)
    expect(await page.text()).not.toContain('cdn.jsdelivr.net')
    const spec = await docsRouter.request('/openapi.json')
    expect(spec.status).toBe(200)
    expect(await spec.json()).toMatchObject({ openapi: '3.1.0' })
  })

  it('is served in production only when IAM_API_DOCS_UI asks for it', async () => {
    env.IAM_API_DOCS_UI = true
    expect((await docsRouter.request('/')).status).toBe(200)
    env.NODE_ENV = 'development'
    env.IAM_API_DOCS_UI = false
    expect((await docsRouter.request('/')).status).toBe(404)
  })

  it('pins the CDN bundle to one version and restricts the page with a content security policy', async () => {
    env.NODE_ENV = 'development'
    // On every request, not only the first one.
    await docsRouter.request('/')
    const page = await docsRouter.request('/')
    expect(page.status).toBe(200)
    const html = await page.text()
    const sources = [...html.matchAll(/(?:src|href)="(https:[^"]+)"/g)].map((match) => match[1]!)
    expect(sources.length).toBeGreaterThan(0)
    for (const source of sources) expect(source).toContain(`https://cdn.jsdelivr.net/npm/swagger-ui-dist@${SWAGGER_UI_VERSION}/`)
    const csp = page.headers.get('Content-Security-Policy') ?? ''
    expect(csp).toContain("default-src 'none'")
    expect(csp).toContain('script-src https://cdn.jsdelivr.net')
    expect(csp).toContain("frame-ancestors 'none'")
  })
})

describe('IAM_API_DOCS_UI', () => {
  const base = { DATABASE_URL: 'file:/tmp/x.db', JWT_PRIVATE_KEY_PATH: '/tmp/a', JWT_PUBLIC_KEY_PATH: '/tmp/b', COOKIE_SECRET: 'x'.repeat(32), IAM_AGENT_SECRET: 'x'.repeat(16) }
  it('is unset by default and accepts only exact booleans', () => {
    expect(envSchema.parse(base).IAM_API_DOCS_UI).toBeUndefined()
    expect(envSchema.parse({ ...base, IAM_API_DOCS_UI: 'true' }).IAM_API_DOCS_UI).toBe(true)
    expect(envSchema.parse({ ...base, IAM_API_DOCS_UI: 'false' }).IAM_API_DOCS_UI).toBe(false)
    expect(envSchema.safeParse({ ...base, IAM_API_DOCS_UI: 'yes' }).success).toBe(false)
  })
})
