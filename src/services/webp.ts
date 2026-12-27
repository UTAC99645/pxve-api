import { MAX_DOWNLOAD_BYTES, UA_HEADER } from '@lib/const.ts'
import { assertSafeUrl, safeFetch } from '@lib/ssrf-guard.ts'
import { webpWorkerPool } from './worker/index.ts'

export async function convertWebP(url: string) {
  const reqUrl = new URL(url)
  const imgUrl = await assertSafeUrl(reqUrl.pathname.replace('/api/webp/', '') + reqUrl.search)

  if (!/\.(jpg|jpeg|png|webp)$/i.test(imgUrl.pathname)) throw new Error('Not supported')

  const width = imgUrl.searchParams.get('w')
  if (width) imgUrl.searchParams.delete('w')
  const height = imgUrl.searchParams.get('h')
  if (height) imgUrl.searchParams.delete('h')

  if (width || height) {
    const maxSide = Number(Deno.env.get('WEBP_MAX_SIDE') ?? 4096)
    for (const side of [width, height]) {
      if (side === null) continue
      const n = Number(side)
      if (!Number.isInteger(n) || n < 1 || n > maxSide) {
        throw new Error('Invalid dimensions')
      }
    }
  }

  const imgResp = await safeFetch(imgUrl, { headers: UA_HEADER })
  if (!imgResp.ok) throw new Error('Response not ok.')

  const contentLength = imgResp.headers.get('content-length')
  if (contentLength) {
    const parsed = Number(contentLength)
    if (!Number.isNaN(parsed) && parsed > MAX_DOWNLOAD_BYTES) {
      throw new Error('Payload Too Large')
    }
  }

  const inputBuffer = await imgResp.arrayBuffer()
  if (inputBuffer.byteLength > MAX_DOWNLOAD_BYTES) {
    throw new Error('Payload Too Large')
  }
  const options = width && height ? { width, height } : {}

  const result = await webpWorkerPool.addTask({ inputBuffer, options })
  if (result.status !== 'success') {
    throw new Error(result.error)
  }

  const headers: Record<string, string> = {}
  headers['Content-Type'] = 'image/webp'
  // CDN caches the converted result so repeat requests never reach the container.
  headers['Cache-Control'] = 'public, max-age=31536000, s-maxage=86400, stale-while-revalidate=604800'

  return {
    data: result.data,
    headers,
  }
}
