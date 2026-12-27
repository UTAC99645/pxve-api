import { Hono } from 'hono'
import { cors } from 'hono/cors'
import { prettyJSON } from 'hono/pretty-json'
import { secureHeaders } from 'hono/secure-headers'
import { serveStatic } from 'hono/deno'
import { createOpenApiDocument } from 'hono-zod-openapi'

import { isDedupableRequest, RequestDeduper } from '@lib/request-deduper.ts'
import { toPublicError } from '@lib/sanitize.ts'
import { optionalAuth } from './middlewares/optional-auth.ts'
import { logger } from './middlewares/logger.ts'
import { rateLimit } from './middlewares/rate-limit.ts'
import { blocker, isAllowedOrigin } from './middlewares/blocker.ts'
import { sharedCredentialGuard, type ServerCredentialKind } from './middlewares/shared-credential-guard.ts'
import { cache } from './middlewares/cache.ts'
import { lightweightEtag } from './middlewares/etag.ts'
import { routes } from './routes/index.ts'

const app = new Hono()

app.use(logger())
app.use(
  cors({
    origin: (o, c) => {
      try {
        const host = new URL(c.req.url).host
        return isAllowedOrigin(o, host) ? o : undefined
      } catch {
        return undefined
      }
    },
    maxAge: 3600,
    credentials: true,
  })
)
app.use(rateLimit())
app.use(optionalAuth())

// Server-side shared credentials (PIXIV_COOKIE, PIXIV_ACCOUNT_TOKEN, SAUCENAO_API_KEY,
// SILICONClOUD_APT_KEY, X cookies, Gelbooru key) are refused for unauthenticated
// callers unless API_TOKEN is configured or ALLOW_PUBLIC_SHARED_CREDENTIALS=1.
app.use('/api/pixiv', sharedCredentialGuard(['pixivToken']))
app.use('/api/pixiv/*', sharedCredentialGuard(['pixivToken']))
app.use('/api/pixiv-now/*', sharedCredentialGuard(['pixivNowCookie']))
app.use('/api/pixiv-web-api/*', sharedCredentialGuard(['pixivCookie']))
app.use('/api/pixiv-novel-translate/*', sharedCredentialGuard(c => {
  const kinds: ServerCredentialKind[] = ['pixivCookie']
  const srv = c.req.query('srv')
  if (srv === 'sc') kinds.push('silicon')
  if (srv === 'yd') kinds.push('youdao')
  return kinds
}))
app.use('/api/sauce', sharedCredentialGuard(['saucenao']))
app.use('/api/sauce/*', sharedCredentialGuard(['saucenao']))
app.use('/api/x/media', sharedCredentialGuard(['xMedia']))
app.use('/api/pid-recover/*', sharedCredentialGuard(['gelbooru']))
app.use('/api/pid/*', sharedCredentialGuard(['pixivToken', 'pixivCookie', 'gelbooru']))
app.use('/api/ugoira/*', sharedCredentialGuard(c => (c.req.query('zip') ? [] : ['pixivCookie'])))
app.use(secureHeaders({ crossOriginResourcePolicy: 'same-site' }))
app.use(blocker())
app.use('*', lightweightEtag())
app.use(prettyJSON())

if (!Deno.args.includes('--dev') && Deno.env.get('ENABLE_CACHE') == '1') {
  app.get(
    '*',
    cache({
      cacheName: 'pxve-api',
      cacheControl: 'max-age=600',
      maxAge: 600 * 1000, // 10min
      maxSizeBytes: 1024 * 1024 * 1024, // 1024MB
      maxEntries: Number(Deno.env.get('CACHE_MAX_ENTRIES') || '5000'),
      cleanupInterval: 5 * 60 * 1000, // 5min
    })
  )
}

app.route('/', routes)

app.get('/robots.txt', serveStatic({ path: './public/robots.txt' }))
app.get('/favicon.ico', serveStatic({ path: './public/favicon.ico' }))

const description = /* markdown */ `
**API Service for [Pixiv Viewer](https://pixiv.pictures)**

一个实现了 Pixiv 相关站点的易用化 API 的程序，供 [Pixiv Viewer](https://github.com/asadahimeka/pixiv-viewer) 使用。

与 [HibiAPI](https://github.com/mixmoe/HibiAPI) 部分兼容。

A program that implements easy-to-use APIs for Pixiv-related websites, intended for use with the [Pixiv Viewer](https://github.com/asadahimeka/pixiv-viewer).

Partially compatible with HibiAPI.

*PxveAPI Documents* :
- [Scalar](/docs) (Easier to read and more beautiful)
- [Swagger UI](/swagger) (Integrated interactive testing function)

*HibiAPI Documents* :
- [Scalar](/docs/hibiapi) (Easier to read and more beautiful)
- [Swagger UI](/swagger/hibiapi) (Integrated interactive testing function)

*Project* :
- [asadahimeka/pxve-api](https://github.com/asadahimeka/pxve-api)
- [mixmoe/HibiAPI](https://github.com/mixmoe/HibiAPI)
`.trim()

createOpenApiDocument(
  app,
  { info: { title: 'Pxve API', version: '1.9.2', description } },
  { routeName: '/openapi.json' }
)

const cdn = 'https://unpkg.com/@scalar/api-reference@1.43.11/dist/browser/standalone.js'
app.get('/openapi-hibiapi.json', serveStatic({ path: './public/openapi-hibiapi.json' }))
// Docs UI bundles are loaded on demand so they don't add startup CPU to API requests.
app.get('/docs', async c => {
  const { Scalar: scalarHandler } = await import('@scalar/hono-api-reference')
  return scalarHandler({ url: '/openapi.json', theme: 'elysiajs', pageTitle: 'Pxve API', cdn })(c, async () => {})
})
app.get('/docs/hibiapi', async c => {
  const { Scalar: scalarHandler } = await import('@scalar/hono-api-reference')
  return scalarHandler({ url: '/openapi-hibiapi.json', theme: 'purple', pageTitle: 'HibiAPI', cdn })(c, async () => {})
})
app.get('/swagger', async c => {
  const { swaggerUI: swaggerHandler } = await import('@hono/swagger-ui')
  return swaggerHandler({ url: '/openapi.json' })(c, async () => {})
})
app.get('/swagger/hibiapi', async c => {
  const { swaggerUI: swaggerHandler } = await import('@hono/swagger-ui')
  return swaggerHandler({ url: '/openapi-hibiapi.json' })(c, async () => {})
})

app.notFound(c => c.json({ error: 'Not Found' }, 404))
app.onError((err, c) => c.json(toPublicError(err), 500))

const deduper = new RequestDeduper()
const port = Number(Deno.env.get('PORT') ?? 3021)
// `deno task start/dev` 直接运行本文件时启动 HTTP 服务；
// 被其他入口导入时只导出 app，由调用方自行驱动 app.fetch。
if (import.meta.main) {
  Deno.serve({ hostname: '0.0.0.0', port }, (req, ...args) =>
    isDedupableRequest(req)
      ? deduper.run(req.url, async () => await app.fetch(req, ...args))
      : app.fetch(req, ...args)
  )
}

export { app }
