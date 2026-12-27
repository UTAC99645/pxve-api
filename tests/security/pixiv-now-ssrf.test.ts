import { assertEquals, assertThrows } from '@std/assert'

// Must be set before importing the service module (constant read at module load).
Deno.env.set('PIXIV_COOKIE', 'PHPSESSID=server-secret-cookie')

const { Hono } = await import('hono')
const { pixivNowRoute } = await import('../../src/routes/pixiv/pixiv-now.ts')

function createApp() {
  return new Hono().route('/api', pixivNowRoute)
}

function stubFetch() {
  const calls: Array<{ url: string; init: RequestInit | undefined }> = []
  const original = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: typeof input === 'string' ? input : input instanceof Request ? input.url : input.toString(), init })
    return new Response(JSON.stringify({ body: { ok: true } }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })
  }) as typeof fetch
  return { calls, restore: () => (globalThis.fetch = original) }
}

Deno.test('pixiv-now security - protocol-relative path cannot redirect upstream host or leak cookie', async () => {
  const app = createApp()
  const { calls, restore } = stubFetch()
  try {
    // Both raw // (path traversal) and percent-encoded variants must be rejected.
    for (const path of [
      '/api/pixiv-now/http//attacker.example/leak.php',
      '/api/pixiv-now/http/%2F%2Fattacker.example/leak.php',
      '/api/pixiv-now/http/\\attacker.example/leak.php',
    ]) {
      const res = await app.request(path)
      assertEquals(res.status, 400, `${path} must be rejected`)
    }
    assertEquals(calls.length, 0, 'rejected paths must never trigger an upstream fetch')
  } finally {
    restore()
  }
})

Deno.test('pixiv-now security - valid GET still reaches www.pixiv.net with server cookie', async () => {
  const app = createApp()
  const { calls, restore } = stubFetch()
  try {
    const res = await app.request('/api/pixiv-now/http/ajax/illust/123')
    assertEquals(res.status, 200)
    assertEquals(calls.length, 1)
    assertEquals(calls[0].url.startsWith('https://www.pixiv.net/ajax/illust/123'), true)
    assertEquals((calls[0].init?.headers as Record<string, string>)?.cookie, 'PHPSESSID=server-secret-cookie')
  } finally {
    restore()
  }
})

Deno.test('pixiv-now security - _anon=1 does not attach server cookie', async () => {
  const app = createApp()
  const { calls, restore } = stubFetch()
  try {
    const res = await app.request('/api/pixiv-now/http/ajax/illust/123?_anon=1')
    assertEquals(res.status, 200)
    assertEquals(calls.length, 1)
    assertEquals((calls[0].init?.headers as Record<string, string>)?.cookie, undefined)
  } finally {
    restore()
  }
})

Deno.test('pixiv-now service - resolvePixivUrl rejects external origins', async () => {
  const { resolvePixivUrl } = await import('../../src/services/pixiv/pixiv-now.ts')
  assertEquals(resolvePixivUrl('/ajax/test').origin, 'https://www.pixiv.net')
  assertThrows(() => resolvePixivUrl('//attacker.example/x.php'), Error, 'Invalid pixiv path')
  assertThrows(() => resolvePixivUrl('https://attacker.example/x.php'), Error, 'Invalid pixiv path')
})
