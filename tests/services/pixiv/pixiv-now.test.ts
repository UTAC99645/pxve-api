import { assertEquals, assertExists, assertRejects } from '@std/assert'
import { getSessionUserMeta, objectToQueryString, request } from '../../../src/services/pixiv/pixiv-now.ts'

Deno.test('pixiv-now - objectToQueryString handles empty params', () => {
  const result = objectToQueryString(undefined)
  assertEquals(result === '' || result === '?', true)
})

Deno.test('pixiv-now - objectToQueryString handles query params', () => {
  const result = objectToQueryString({ id: '123', type: 'illustration' })
  assertEquals(result.includes('id=123'), true)
  assertEquals(result.includes('type=illustration'), true)
})

Deno.test('pixiv-now - objectToQueryString handles array params', () => {
  const result = objectToQueryString({ tags: ['tag1', 'tag2'] })
  assertEquals(result.includes('tags=tag1'), true)
  assertEquals(result.includes('tags=tag2'), true)
})

Deno.test('pixiv-now - getSessionUserMeta parses legacy global meta', async () => {
  const html = `
    <html>
      <head>
        <meta name="global-data" content='{"userData":{"id":123,"name":"test"},"token":"abc123"}'>
      </head>
    </html>
  `

  const result = await getSessionUserMeta(html)
  assertEquals(result.userData.id, 123)
  assertEquals(result.userData.name, 'test')
  assertEquals(result.token, 'abc123')
})

Deno.test('pixiv-now - getSessionUserMeta throws on invalid meta', async () => {
  const html = '<html><head></head><body>no meta</body></html>'

  let threw = false
  try {
    await getSessionUserMeta(html)
  } catch (e) {
    threw = true
    assertEquals((e as Error).message.includes('未知的'), true)
  }
  assertEquals(threw, true)
})

Deno.test('pixiv-now - request uses manual redirects and rejects upstream redirects', async () => {
  const originalFetch = globalThis.fetch
  let seenRedirect: RequestRedirect | undefined
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    seenRedirect = init?.redirect
    return new Response(null, { status: 302, headers: { location: 'https://attacker.example/leak' } })
  }) as typeof fetch

  try {
    await assertRejects(() => request({ path: '/ajax/test' }), Error, 'Unexpected redirect')
    assertEquals(seenRedirect, 'manual')
  } finally {
    globalThis.fetch = originalFetch
  }
})
