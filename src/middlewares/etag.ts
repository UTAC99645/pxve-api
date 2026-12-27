import type { MiddlewareHandler } from 'hono'

const MAX_ETAG_BYTES = 1024 * 1024

const isTextual = (contentType: string): boolean => {
  const ct = contentType.toLowerCase()
  if (!ct || ct.includes('text/event-stream')) return false
  return (
    ct.includes('application/json') ||
    ct.includes('+json') ||
    ct.startsWith('text/plain') ||
    ct.startsWith('text/html') ||
    ct.startsWith('text/xml') ||
    ct.startsWith('application/xml')
  )
}

/**
 * Conditional ETag for small text/JSON responses only.
 *
 * Hashing every response body (images, video, proxy streams) wastes CPU and
 * memory; binary/streaming responses already rely on Cache-Control / CDN.
 */
export const lightweightEtag = (): MiddlewareHandler => async (c, next) => {
  await next()

  const method = c.req.method
  if (method !== 'GET' && method !== 'HEAD') return
  if (c.res.status !== 200) return
  if (c.res.headers.has('etag')) return

  const contentType = c.res.headers.get('content-type') || ''
  if (!isTextual(contentType)) return

  const declaredLength = Number(c.res.headers.get('content-length') || 0)
  if (declaredLength > MAX_ETAG_BYTES) return

  const body = await c.res.clone().arrayBuffer()
  if (body.byteLength > MAX_ETAG_BYTES) return

  const digest = await crypto.subtle.digest('SHA-1', body)
  const etag = `"${
    Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
  }"`

  const ifNoneMatch = c.req.header('if-none-match')
  const matches =
    ifNoneMatch === '*' ||
    (ifNoneMatch?.split(',').some(tag => tag.trim().replace(/^W\//, '') === etag) ?? false)

  if (matches) {
    await c.res.body?.cancel().catch(() => {})
    const headers = new Headers()
    for (const name of ['cache-control', 'content-location', 'date', 'expires', 'vary']) {
      const value = c.res.headers.get(name)
      if (value !== null) headers.set(name, value)
    }
    headers.set('etag', etag)
    c.res = new Response(null, { status: 304, headers })
    return
  }

  c.res.headers.set('etag', etag)
}
