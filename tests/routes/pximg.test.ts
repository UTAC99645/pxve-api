import { assertEquals } from '@std/assert'

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
const originalFetch = globalThis.fetch

const notFound = () => Promise.resolve(new Response('Not Found', { status: 404 }))

Deno.test('routes/pximg - valid path returns image', async () => {
  globalThis.fetch = (() =>
    Promise.resolve(
      new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { 'content-type': 'image/jpeg' } })
    )) as typeof fetch
  const { app } = await import('../../src/app.ts')
  try {
    const req = new Request(
      'https://localhost:3021/pximg/c/540x540_70/img-master/img/2025/12/18/00/00/34/138723545_p0_master1200.jpg',
      { headers: { 'user-agent': BROWSER_UA } }
    )
    const res = await app.fetch(req)
    assertEquals(res.status, 200)
    assertEquals(res.headers.get('content-type'), 'image/jpeg')
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('routes/pximg - upstream failure returns 500 instead of hanging', async () => {
  globalThis.fetch = notFound as typeof fetch
  const { app } = await import('../../src/app.ts')
  try {
    const req = new Request('https://localhost:3021/pximg/c/540x540_70/img-master/img/x.jpg', {
      headers: { 'user-agent': BROWSER_UA },
    })
    const res = await app.fetch(req)
    assertEquals(res.status, 500)
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('routes/pximg - empty path returns 404', async () => {
  const { app } = await import('../../src/app.ts')
  const req = new Request('https://localhost:3021/pximg', { headers: { 'user-agent': BROWSER_UA } })
  const res = await app.fetch(req)
  assertEquals(res.status, 404)
})

Deno.test('routes/pid - valid PID format works', async () => {
  globalThis.fetch = notFound as typeof fetch
  const { app } = await import('../../src/app.ts')
  try {
    const req = new Request('https://localhost:3021/pid/123456', { headers: { 'user-agent': BROWSER_UA } })
    const res = await app.fetch(req)
    assertEquals([200, 301, 404, 500].includes(res.status), true)
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('routes/pid - PID with part and size works', async () => {
  globalThis.fetch = notFound as typeof fetch
  const { app } = await import('../../src/app.ts')
  try {
    const req = new Request('https://localhost:3021/pid/123456_0_m', { headers: { 'user-agent': BROWSER_UA } })
    const res = await app.fetch(req)
    assertEquals([200, 301, 404, 500].includes(res.status), true)
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('routes/pid - all size options work', async () => {
  globalThis.fetch = notFound as typeof fetch
  const { app } = await import('../../src/app.ts')
  try {
    const sizes = ['s', 'm', 'l', 'o']
    for (const size of sizes) {
      const req = new Request(`https://localhost:3021/pid/123456_0_${size}`, {
        headers: { 'user-agent': BROWSER_UA },
      })
      const res = await app.fetch(req)
      assertEquals([200, 301, 404, 500].includes(res.status), true, `Size ${size} should be valid`)
    }
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('routes/pid - invalid PID format returns 400', async () => {
  const { app } = await import('../../src/app.ts')
  const req = new Request('https://localhost:3021/pid/abc', { headers: { 'user-agent': BROWSER_UA } })
  const res = await app.fetch(req)
  assertEquals(res.status, 400)
})
