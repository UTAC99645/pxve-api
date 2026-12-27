import { Hono } from 'hono'
import { assertEquals } from '@std/assert'
import { optionalAuth } from '../../src/middlewares/optional-auth.ts'
import { sharedCredentialGuard } from '../../src/middlewares/shared-credential-guard.ts'

function makeApp(kind: 'pixivCookie' | 'pixivNowCookie' | 'pixivToken') {
  const app = new Hono()
  app.use(optionalAuth())
  app.use('/api/test', sharedCredentialGuard([kind]))
  app.get('/api/test', c => c.text('ok'))
  return app
}

function withEnv(env: Record<string, string | undefined>, fn: () => Promise<void>): Promise<void> {
  const prev: Record<string, string | undefined> = {}
  for (const key of Object.keys(env)) prev[key] = Deno.env.get(key)
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) Deno.env.delete(key)
    else Deno.env.set(key, value)
  }
  return fn().finally(() => {
    for (const [key, value] of Object.entries(prev)) {
      if (value === undefined) Deno.env.delete(key)
      else Deno.env.set(key, value)
    }
  })
}

Deno.test('shared credential guard - blocks unauthenticated use of server pixiv cookie', async () => {
  await withEnv(
    {
      PIXIV_COOKIE: 'PHPSESSID=server-secret',
      API_TOKEN: undefined,
      ALLOW_PUBLIC_SHARED_CREDENTIALS: undefined,
    },
    async () => {
      const app = makeApp('pixivNowCookie')
      assertEquals((await app.request('/api/test')).status, 403)
    }
  )
})

Deno.test('shared credential guard - allows caller-supplied pixiv credentials for pixiv-now', async () => {
  await withEnv(
    {
      PIXIV_COOKIE: 'PHPSESSID=server-secret',
      API_TOKEN: undefined,
      ALLOW_PUBLIC_SHARED_CREDENTIALS: undefined,
    },
    async () => {
      const app = makeApp('pixivNowCookie')
      assertEquals((await app.request('/api/test', { headers: { 'x-auth': 'PHPSESSID=user' } })).status, 200)
      assertEquals((await app.request('/api/test', { headers: { cookie: 'PHPSESSID=user' } })).status, 200)
    }
  )
})

Deno.test('shared credential guard - server-only pixiv cookie routes do not accept client credentials', async () => {
  await withEnv(
    {
      PIXIV_COOKIE: 'PHPSESSID=server-secret',
      API_TOKEN: undefined,
      ALLOW_PUBLIC_SHARED_CREDENTIALS: undefined,
    },
    async () => {
      const app = makeApp('pixivCookie')
      assertEquals((await app.request('/api/test', { headers: { 'x-auth': 'PHPSESSID=user' } })).status, 403)
      assertEquals((await app.request('/api/test', { headers: { cookie: 'PHPSESSID=user' } })).status, 403)
    }
  )
})

Deno.test('shared credential guard - explicit opt-in allows public shared credential use', async () => {
  await withEnv(
    {
      PIXIV_ACCOUNT_TOKEN: 'refresh-token',
      API_TOKEN: undefined,
      ALLOW_PUBLIC_SHARED_CREDENTIALS: '1',
    },
    async () => {
      const app = makeApp('pixivToken')
      assertEquals((await app.request('/api/test', { headers: { 'x-auth': 'PHPSESSID=user' } })).status, 200)
    }
  )
})

Deno.test('shared credential guard - API_TOKEN authenticates shared credential routes', async () => {
  await withEnv(
    {
      PIXIV_ACCOUNT_TOKEN: 'refresh-token',
      API_TOKEN: 'gateway-secret',
      ALLOW_PUBLIC_SHARED_CREDENTIALS: undefined,
    },
    async () => {
      const app = makeApp('pixivToken')
      assertEquals((await app.request('/api/test')).status, 401)
      assertEquals((await app.request('/api/test', { headers: { 'x-auth': 'PHPSESSID=user' } })).status, 401)
      assertEquals(
        (await app.request('/api/test', { headers: { 'x-api-token': 'gateway-secret' } })).status,
        200
      )
    }
  )
})

Deno.test('shared credential guard - passes when no server credential is configured', async () => {
  await withEnv(
    {
      PIXIV_COOKIE: undefined,
      PIXIV_ACCOUNT_TOKEN: undefined,
      PIXIV_ACCOUNT_TOKEN_ALTS: undefined,
      API_TOKEN: undefined,
      ALLOW_PUBLIC_SHARED_CREDENTIALS: undefined,
    },
    async () => {
      const app = makeApp('pixivNowCookie')
      assertEquals((await app.request('/api/test')).status, 200)
    }
  )
})

Deno.test('shared credential guard - blocks unauthenticated X Media cookie use', async () => {
  await withEnv(
    {
      X_MEDIA_COOKIES: '{"auth_token":"a","ct0":"b"}',
      API_TOKEN: undefined,
      ALLOW_PUBLIC_SHARED_CREDENTIALS: undefined,
    },
    async () => {
      const app = new Hono()
      app.use('/x-media', sharedCredentialGuard(['xMedia']))
      app.get('/x-media', c => c.text('ok'))
      assertEquals((await app.request('/x-media')).status, 403)
    }
  )
})
