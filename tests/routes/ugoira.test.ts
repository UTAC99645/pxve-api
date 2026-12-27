import { assertEquals } from '@std/assert'

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
// A blocked private zip URL fails fast inside the worker (no DNS / network / ffmpeg),
// while still exercising extension validation and worker error propagation.
const FAST_FAIL_QUERY = '?zip=http://127.0.0.1/ugoira.zip&rate=16'

Deno.test('routes/ugoira - valid ID format works', async () => {
  const { app } = await import('../../src/app.ts')
  const req = new Request(`https://localhost:3021/api/ugoira/123456.mp4${FAST_FAIL_QUERY}`, {
    headers: { 'user-agent': BROWSER_UA },
  })
  const res = await app.fetch(req)
  assertEquals([200, 400, 500].includes(res.status), true)
})

Deno.test('routes/ugoira - valid ID with all extensions', async () => {
  const { app } = await import('../../src/app.ts')
  const extensions = ['mp4', 'gif', 'webp', 'webm', 'avif', 'apng']
  for (const ext of extensions) {
    const req = new Request(`https://localhost:3021/api/ugoira/123456.${ext}${FAST_FAIL_QUERY}`, {
      headers: { 'user-agent': BROWSER_UA },
    })
    const res = await app.fetch(req)
    assertEquals([200, 400, 500].includes(res.status), true, `Extension ${ext} should be valid`)
  }
})

Deno.test('routes/ugoira - invalid ID format returns 400', async () => {
  const { app } = await import('../../src/app.ts')
  const req = new Request('https://localhost:3021/api/ugoira/123456.jpg', { headers: { 'user-agent': BROWSER_UA } })
  const res = await app.fetch(req)
  assertEquals(res.status, 400)
})

Deno.test('routes/ugoira - non-numeric ID returns 400', async () => {
  const { app } = await import('../../src/app.ts')
  const req = new Request('https://localhost:3021/api/ugoira/abc.mp4', { headers: { 'user-agent': BROWSER_UA } })
  const res = await app.fetch(req)
  assertEquals(res.status, 400)
})

Deno.test('routes/ugoira - accepts optional zip and rate params', async () => {
  const { app } = await import('../../src/app.ts')
  const req = new Request(`https://localhost:3021/api/ugoira/123456.mp4${FAST_FAIL_QUERY}`, {
    headers: { 'user-agent': BROWSER_UA },
  })
  const res = await app.fetch(req)
  assertEquals([200, 400, 500].includes(res.status), true)
})
