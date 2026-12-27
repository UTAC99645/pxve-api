import { assertEquals, assertRejects } from '@std/assert'
import {
  assertSafeUrl,
  getPinnedHttpClient,
  parseConnectAuthority,
  safeFetch,
} from '../../src/lib/ssrf-guard.ts'

Deno.test('parseConnectAuthority - parses IPv4 and IPv6 authorities', () => {
  assertEquals(parseConnectAuthority('example.com:443'), { hostname: 'example.com', port: 443 })
  assertEquals(parseConnectAuthority('127.0.0.1:8080'), { hostname: '127.0.0.1', port: 8080 })
  assertEquals(parseConnectAuthority('[2606:4700::1]:443'), { hostname: '2606:4700::1', port: 443 })
  for (const bad of ['example.com', 'example.com:0', 'example.com:70000', '[::1', ':443', '']) {
    let threw = false
    try {
      parseConnectAuthority(bad)
    } catch {
      threw = true
    }
    assertEquals(threw, true, `expected ${JSON.stringify(bad)} to be rejected`)
  }
})

Deno.test('pinned egress proxy - rejects private targets even when called directly, allows with allowPrivate', async () => {
  const server = Deno.serve({ hostname: '127.0.0.1', port: 0, onListen: () => {} }, () => new Response('local-ok'))
  const port = (server.addr as Deno.NetAddr).port
  const prevBlockPrivate = Deno.env.get('PROXY_BLOCK_PRIVATE')
  Deno.env.set('PROXY_BLOCK_PRIVATE', '1')
  try {
    // Bypass assertSafeUrl entirely: the egress proxy itself must still block
    // the connection to a private address (defense against DNS rebinding).
    const denied = await fetch(`http://127.0.0.1:${port}/denied`, {
      client: getPinnedHttpClient(false),
      redirect: 'manual',
      signal: AbortSignal.timeout(8000),
    })
    assertEquals(denied.status, 403)
    await denied.body?.cancel()

    const allowed = await fetch(`http://127.0.0.1:${port}/allowed`, {
      client: getPinnedHttpClient(true),
      redirect: 'manual',
      signal: AbortSignal.timeout(8000),
    })
    assertEquals(allowed.status, 200)
    assertEquals(await allowed.text(), 'local-ok')
  } finally {
    if (prevBlockPrivate === undefined) Deno.env.delete('PROXY_BLOCK_PRIVATE')
    else Deno.env.set('PROXY_BLOCK_PRIVATE', prevBlockPrivate)
    await server.shutdown()
  }
})

Deno.test('safeFetch - pins plain HTTP connections through the local egress proxy', async () => {
  const server = Deno.serve({ hostname: '127.0.0.1', port: 0, onListen: () => {} }, req =>
    new Response(`path=${new URL(req.url).pathname}`, { headers: { 'x-local': '1' } })
  )
  const port = (server.addr as Deno.NetAddr).port
  try {
    const res = await safeFetch(
      `http://127.0.0.1:${port}/pinned?q=1`,
      { headers: { 'x-test': 'ok' } },
      { allowPrivate: true }
    )
    assertEquals(res.status, 200)
    assertEquals(await res.text(), 'path=/pinned')
    assertEquals(res.headers.get('x-local'), '1')
  } finally {
    await server.shutdown()
  }
})

Deno.test('safeFetch - private targets remain blocked by default', async () => {
  await assertRejects(() => safeFetch('http://127.0.0.1:3021/internal'), Error, 'blocked private')
  await assertRejects(() => assertSafeUrl('http://169.254.169.254/latest/meta-data/'), Error, 'blocked private')
})
