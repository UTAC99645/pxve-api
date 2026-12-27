import { proxy } from 'hono/proxy'
import { GET_API_TOKEN, MAX_DOWNLOAD_BYTES, PIXIV_COOKIE } from '@lib/const.ts'
import { requestMayUseServerCredentials } from '@lib/gateway-auth.ts'
import { assertSafeUrl, getPinnedHttpClient } from '@lib/ssrf-guard.ts'

export async function commonProxy(req: Request) {
  const url = new URL(req.url)
  const target = url.pathname.replace('/proxy/', '') + url.search
  const reqUrl = await assertSafeUrl(target)

  const reqHeaders = new Headers(req.headers)
  const delHeaderKeys = [
    'host',
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
    'cf-visitor',
    'x-real-ip',
    'x-vercel-proxied-for',
    'cf-connecting-ip',
    'cdn-loop',
    'cf-ray',
    'x-vercel-ip-latitude',
    'x-vercel-forwarded-for',
    'forwarded',
    'x-vercel-id',
    'x-vercel-deployment-url',
    'x-forwarded-host',
    'x-vercel-ip-longitude',
    'x-forwarded-proto',
    'cf-ipcountry',
    'x-vercel-ip-country-region',
    'x-vercel-ip-timezone',
    'x-forwarded-for',
    'x-vercel-proxy-signature-ts',
    'x-vercel-ip-city',
    'x-vercel-ip-country',
    'x-vercel-proxy-signature',
    'x-middleware-invoke',
    'x-invoke-path',
    'x-invoke-query',
    'x-invoke-output',
    'x-forwarded-port',
  ]

  delHeaderKeys.forEach(key => {
    reqHeaders.delete(key)
  })

  // Never forward gateway credentials or client-application secrets to arbitrary upstream hosts.
  reqHeaders.delete('x-api-token')
  reqHeaders.delete('x-auth')
  reqHeaders.delete('x-csrf-token')
  reqHeaders.delete('cookie')
  const apiToken = GET_API_TOKEN()
  if (apiToken) {
    const auth = reqHeaders.get('authorization')
    if (auth === `Bearer ${apiToken}` || auth === apiToken) {
      reqHeaders.delete('authorization')
    }
  }

  if (reqUrl.hostname != 'yande.re') {
    reqHeaders.set('host', reqUrl.host)
    reqHeaders.set('origin', reqUrl.origin)
    reqHeaders.set('referer', reqUrl.origin + '/')
  }

  if (
    req.method.toUpperCase() == 'GET' &&
    reqUrl.hostname == 'www.pixiv.net' &&
    !reqUrl.search.includes('_anon=1') &&
    PIXIV_COOKIE &&
    requestMayUseServerCredentials(req)
  ) {
    reqHeaders.set('cookie', PIXIV_COOKIE)
  }

  // `redirect: 'manual'` — never follow upstream redirects server-side
  // (otherwise an allowed public URL could 302 to 127.0.0.1 / metadata IP).
  // `customFetch` routes the connection through the pinned egress proxy so the
  // socket always connects to the IP that passed SSRF validation (no DNS
  // rebinding window).
  const pinnedClient = getPinnedHttpClient()
  const resp = await proxy(new Request(reqUrl, req), {
    headers: reqHeaders,
    redirect: 'manual',
    customFetch: (request: Request) => fetch(request, { client: pinnedClient }),
  })

  const contentLength = resp.headers.get('content-length')
  if (contentLength) {
    const parsed = Number(contentLength)
    if (!Number.isNaN(parsed) && parsed > MAX_DOWNLOAD_BYTES) {
      await resp.body?.cancel().catch(() => {})
      return new Response(null, { status: 413, statusText: 'Payload Too Large' })
    }
  }

  const respHeaders = new Headers(resp.headers)
  delHeaderKeys.forEach(key => {
    respHeaders.delete(key)
  })
  // Never allow an upstream target to plant cookies on the API origin.
  respHeaders.delete('set-cookie')

  // Cache anonymous GET image responses at the CDN (public image proxy use case).
  const hadCredentials = Boolean(
    req.headers.get('authorization') ||
      req.headers.get('cookie') ||
      req.headers.get('x-auth') ||
      req.headers.get('x-api-token')
  )
  const upstreamType = (respHeaders.get('content-type') || '').toLowerCase()
  if (!hadCredentials && req.method.toUpperCase() === 'GET' && resp.status === 200 && upstreamType.startsWith('image/')) {
    respHeaders.set('Cache-Control', 'public, max-age=86400, s-maxage=604800, stale-while-revalidate=86400')
  }

  // Enforce MAX_DOWNLOAD_BYTES for chunked / lying Content-Length responses too.
  let body: ReadableStream<Uint8Array> | null = resp.body as unknown as ReadableStream<Uint8Array> | null
  if (body) {
    const reader = body.getReader()
    let total = 0
    body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read()
          if (done) {
            controller.close()
            return
          }
          total += value.byteLength
          if (total > MAX_DOWNLOAD_BYTES) {
            await reader.cancel().catch(() => {})
            controller.error(new Error('Payload Too Large'))
            return
          }
          controller.enqueue(value)
        } catch (err) {
          controller.error(err)
        }
      },
      cancel(reason) {
        return reader.cancel(reason).catch(() => {})
      },
    })
  }

  return new Response(body as BodyInit | null, {
    status: resp.status,
    statusText: resp.statusText,
    headers: respHeaders,
  })
}
