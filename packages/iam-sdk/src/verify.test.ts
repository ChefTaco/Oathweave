import { gzipSync } from 'node:zlib'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { generateKeyPair, SignJWT, exportSPKI } from 'jose'
import type { Principal } from './types.js'

// We need to mock the PublicKeyCache because it fetches from a network URL
// Instead, we'll create a real RSA key pair and test IamVerifier with it
vi.mock('./cache.js', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let mockKey: any = null
  let refreshCount = 0

  return {
    PublicKeyCache: class {
      constructor(public url: string, public ttlMs?: number) {}

      async getKey() {
        if (!mockKey) throw new Error('Mock key not set')
        return { key: mockKey, pem: 'mock-pem' }
      }

      async refresh() {
        refreshCount++
        if (!mockKey) throw new Error('Mock key not set')
        return { key: mockKey, pem: 'mock-pem' }
      }

      // Helpers for testing
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      static setKey(key: any) {
        mockKey = key
      }

      static getRefreshCount() {
        return refreshCount
      }

      static reset() {
        refreshCount = 0
      }
    },
  }
})

// Import after mock
import { IamVerifier, DEFAULT_IAM_ISSUER } from './verify.js'
import { PublicKeyCache } from './cache.js'

describe('IamVerifier', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let privateKey: any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let publicKey: any
  let verifier: IamVerifier

  beforeEach(async () => {
    const keyPair = await generateKeyPair('RS256')
    privateKey = keyPair.privateKey
    publicKey = keyPair.publicKey
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    ;(PublicKeyCache as unknown as { setKey: (k: any) => void }).setKey(publicKey)
    ;(PublicKeyCache as unknown as { reset: () => void }).reset()

    verifier = new IamVerifier({
      publicKeyUrl: 'https://test/public-key',
      issuer: 'test-issuer',
    })
  })

  async function signToken(claims: Record<string, unknown> = {}): Promise<string> {
    return new SignJWT({
      actorType: 'USER',
      email: 'alice@example.com',
      username: 'alice',
      roles: ['ADMIN'],
      permissions: ['iam:users:read', 'iam:audit:read'],
      sessionId: 'sess-1',
      ...claims,
    })
      .setProtectedHeader({ alg: 'RS256' })
      .setSubject('user-1')
      .setIssuer('test-issuer')
      .setIssuedAt()
      .setExpirationTime('1h')
      .setJti('jti-1')
      .sign(privateKey)
  }

  describe('verify', () => {
    it('returns principal for a valid token', async () => {
      const token = await signToken()
      const principal = await verifier.verify(token)

      expect(principal.sub).toBe('user-1')
      expect(principal.actorType).toBe('USER')
      expect(principal.email).toBe('alice@example.com')
      expect(principal.username).toBe('alice')
      expect(principal.roles).toEqual(['ADMIN'])
      expect(principal.permissions).toContain('iam:users:read')
      expect(principal.sessionId).toBe('sess-1')
    })

    it('verifies large compact grant sets without changing authorization', async () => {
      const roles = Array.from({ length: 250 }, (_, n) => 'fixture-project-authorization-role-with-a-long-name-'.repeat(2) + n)
      const permissions = ['project:read', 'project:write']
      const token = await new SignJWT({
        actorType: 'USER', hive_grants: gzipSync(JSON.stringify({ roles, permissions })).toString('base64url'),
      })
        .setProtectedHeader({ alg: 'RS256', crit: ['hive_grants'], hive_grants: 'gzip-v1' })
        .setIssuer('test-issuer').setSubject('user-1').setExpirationTime('5m')
        .sign(privateKey, { crit: { hive_grants: true } })
      const principal = await verifier.verify(token)
      expect(principal.roles).toEqual(roles)
      expect(principal.permissions).toEqual(permissions)
    })

    describe('other tokens the same key signs', () => {
      const sign = (claims: Record<string, unknown>, audience?: string) => {
        const jwt = new SignJWT(claims)
          .setProtectedHeader({ alg: 'RS256' })
          .setSubject('user-1')
          .setIssuer('test-issuer')
          .setIssuedAt()
          .setExpirationTime('5m')
          .setJti('jti-other')
        if (audience) jwt.setAudience(audience)
        return jwt.sign(privateKey)
      }

      it('refuses a sign-in challenge issued before the second factor', async () => {
        const token = await sign({ purpose: 'mfa_challenge', email: 'alice@example.com', username: 'alice', passwordVersion: 0 })
        await expect(verifier.verify(token)).rejects.toThrow('IAM token verification failed')
      })

      it('refuses a browser session cookie and an authorization ticket', async () => {
        await expect(verifier.verify(await sign({ purpose: 'browser_sso', sessionId: 'sess-1' }, 'fixture-browser'))).rejects.toThrow('IAM token verification failed')
        await expect(verifier.verify(await sign({ purpose: 'authorize_login', bnd: 'fixture', rat: 1 }, 'fixture-ticket'))).rejects.toThrow('IAM token verification failed')
      })

      it('refuses a token that states a purpose even when it also carries access claims', async () => {
        const token = await sign({ purpose: 'mfa_challenge', actorType: 'USER', roles: ['ADMIN'], permissions: ['*'] })
        await expect(verifier.verify(token)).rejects.toThrow('not an access token')
      })

      it('refuses an ID token and any token without the access claims', async () => {
        await expect(verifier.verify(await sign({ email: 'alice@example.com', nonce: 'fixture' }))).rejects.toThrow('required access-token claims are missing')
        await expect(verifier.verify(await sign({ actorType: 'USER', roles: 'ADMIN', permissions: [] }))).rejects.toThrow('IAM token verification failed')
        await expect(verifier.verify(await sign({ actorType: 'ROOT', roles: [], permissions: [] }))).rejects.toThrow('IAM token verification failed')
      })

      it('does not fetch the key again for a token that verified but is not an access token', async () => {
        const before = (PublicKeyCache as unknown as { getRefreshCount: () => number }).getRefreshCount()
        await expect(verifier.verify(await sign({ purpose: 'browser_sso', sessionId: 'sess-1' }))).rejects.toThrow()
        expect((PublicKeyCache as unknown as { getRefreshCount: () => number }).getRefreshCount()).toBe(before)
      })
    })

    it('rejects expired tokens after retry', async () => {
      const token = await new SignJWT({
        actorType: 'USER',
        roles: [],
        permissions: [],
      })
        .setProtectedHeader({ alg: 'RS256' })
        .setSubject('user-1')
        .setIssuer('test-issuer')
        .setIssuedAt(Math.floor(Date.now() / 1000) - 7200)
        .setExpirationTime(Math.floor(Date.now() / 1000) - 3600)
        .setJti('exp-1')
        .sign(privateKey)

      await expect(verifier.verify(token)).rejects.toThrow('IAM token verification failed')
    })

    it('rejects tokens with wrong issuer', async () => {
      const token = await new SignJWT({
        actorType: 'USER',
        roles: [],
        permissions: [],
      })
        .setProtectedHeader({ alg: 'RS256' })
        .setSubject('user-1')
        .setIssuer('wrong-issuer')
        .setIssuedAt()
        .setExpirationTime('1h')
        .setJti('wrong-iss-1')
        .sign(privateKey)

      await expect(verifier.verify(token)).rejects.toThrow('IAM token verification failed')
    })

    async function signWithIssuer(issuer: string): Promise<string> {
      return new SignJWT({ actorType: 'USER', roles: [], permissions: [] })
        .setProtectedHeader({ alg: 'RS256' })
        .setSubject('user-1')
        .setIssuer(issuer)
        .setIssuedAt()
        .setExpirationTime('1h')
        .setJti(`iss-${issuer}`)
        .sign(privateKey)
    }

    it('expects the Oathweave server default issuer when none is configured', async () => {
      expect(DEFAULT_IAM_ISSUER).toBe('hive-iam')
      const unconfigured = new IamVerifier({ publicKeyUrl: 'https://test/public-key' })
      await expect(unconfigured.verify(await signWithIssuer('hive-iam'))).resolves.toMatchObject({ sub: 'user-1' })
      // The pre-1.0.4 default is no longer accepted without configuration.
      await expect(unconfigured.verify(await signWithIssuer('iam-core'))).rejects.toThrow('IAM token verification failed')
    })

    it('lets an explicit issuer override the default', async () => {
      const explicit = new IamVerifier({ publicKeyUrl: 'https://test/public-key', issuer: 'https://identity.example.com' })
      await expect(explicit.verify(await signWithIssuer('https://identity.example.com'))).resolves.toMatchObject({ sub: 'user-1' })
      await expect(explicit.verify(await signWithIssuer('hive-iam'))).rejects.toThrow('IAM token verification failed')
      const legacy = new IamVerifier({ publicKeyUrl: 'https://test/public-key', issuer: 'iam-core' })
      await expect(legacy.verify(await signWithIssuer('iam-core'))).resolves.toMatchObject({ sub: 'user-1' })
      await expect(legacy.verify(await signWithIssuer('hive-iam'))).rejects.toThrow('IAM token verification failed')
    })

    it('enforces the configured audience for a disposable machine consumer', async () => {
      const token = await signToken({
        actorType: 'SERVICE_ACCOUNT',
        clientId: 'disposable-consumer',
        roles: [],
        permissions: ['disposable:read'],
        aud: 'disposable-api',
      })
      const consumer = new IamVerifier({
        publicKeyUrl: 'https://test/public-key',
        issuer: 'test-issuer',
        audience: 'disposable-api',
      })
      await expect(consumer.verify(token)).resolves.toMatchObject({
        actorType: 'SERVICE_ACCOUNT',
        clientId: 'disposable-consumer',
        permissions: ['disposable:read'],
      })
      const wrongConsumer = new IamVerifier({
        publicKeyUrl: 'https://test/public-key',
        issuer: 'test-issuer',
        audience: 'different-api',
      })
      await expect(wrongConsumer.verify(token)).rejects.toThrow('IAM token verification failed')
    })

    it('refuses a token without roles and permissions, which every access token carries', async () => {
      const token = await new SignJWT({
        actorType: 'SERVICE_ACCOUNT',
      })
        .setProtectedHeader({ alg: 'RS256' })
        .setSubject('sa-1')
        .setIssuer('test-issuer')
        .setIssuedAt()
        .setExpirationTime('1h')
        .setJti('no-roles')
        .sign(privateKey)

      await expect(verifier.verify(token)).rejects.toThrow('required access-token claims are missing')
    })
  })

  describe('hasPermission', () => {
    const base: Principal = {
      sub: 'u1',
      actorType: 'USER',
      email: 'a@b.com',
      username: 'a',
      roles: [],
      permissions: ['iam:users:read', 'iam:users:write'],
      sessionId: undefined,
      clientId: undefined,
    }

    it('returns true when all permissions present', () => {
      expect(verifier.hasPermission(base, 'iam:users:read')).toBe(true)
      expect(verifier.hasPermission(base, 'iam:users:read', 'iam:users:write')).toBe(true)
    })

    it('returns false when any permission missing', () => {
      expect(verifier.hasPermission(base, 'iam:users:delete')).toBe(false)
      expect(verifier.hasPermission(base, 'iam:users:read', 'iam:users:delete')).toBe(false)
    })

    it('returns true with no required permissions', () => {
      expect(verifier.hasPermission(base)).toBe(true)
    })

    it('does not carry a result from one token of a subject to another', () => {
      expect(verifier.hasPermission(base, 'iam:users:write')).toBe(true)
      const scoped: Principal = { ...base, permissions: ['iam:users:read'] }
      expect(verifier.hasPermission(scoped, 'iam:users:write')).toBe(false)
      const widened: Principal = { ...base, permissions: [...base.permissions, 'iam:users:delete'] }
      expect(verifier.hasPermission(base, 'iam:users:delete')).toBe(false)
      expect(verifier.hasPermission(widened, 'iam:users:delete')).toBe(true)
    })
  })

  describe('hasRole', () => {
    const base: Principal = {
      sub: 'u1',
      actorType: 'USER',
      email: undefined,
      username: undefined,
      roles: ['ADMIN', 'VIEWER'],
      permissions: [],
      sessionId: undefined,
      clientId: undefined,
    }

    it('returns true when any role matches', () => {
      expect(verifier.hasRole(base, 'ADMIN')).toBe(true)
      expect(verifier.hasRole(base, 'SUPER', 'ADMIN')).toBe(true)
    })

    it('returns false when no role matches', () => {
      expect(verifier.hasRole(base, 'SUPER_ADMIN')).toBe(false)
    })

    it('returns false with no required roles', () => {
      expect(verifier.hasRole(base)).toBe(false)
    })
  })
})
