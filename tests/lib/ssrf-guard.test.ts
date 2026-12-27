import { assertEquals, assertRejects } from '@std/assert'
import { assertSafeUrl, isPrivateHostname, isPrivateIp, safeFetch } from '@lib/ssrf-guard.ts'

Deno.test('block private ip', async () => {
  await assertRejects(() => assertSafeUrl('http://192.168.1.1/foo'))
  await assertRejects(() => assertSafeUrl('http://10.0.0.1/'))
  await assertRejects(() => assertSafeUrl('http://169.254.169.254/latest/meta-data/'))
})

Deno.test('block ipv6 loopback and private', async () => {
  // ::1 loopback
  await assertRejects(() => assertSafeUrl('http://[::1]/'))
  // :: (unspecified)
  await assertRejects(() => assertSafeUrl('http://[::]/'))
  // fc00:: unique local
  await assertRejects(() => assertSafeUrl('http://[fc00::1]/'))
  // fd12:3456:789a::1 unique local
  await assertRejects(() => assertSafeUrl('http://[fd12:3456:789a::1]/'))
  // fe80:: link-local
  await assertRejects(() => assertSafeUrl('http://[fe80::1]/'))
  // ::ffff:192.168.1.1 IPv4-mapped private
  await assertRejects(() => assertSafeUrl('http://[::ffff:192.168.1.1]/'))
  // ::ffff:10.0.0.1 IPv4-mapped private
  await assertRejects(() => assertSafeUrl('http://[::ffff:10.0.0.1]/'))
  // ::ffff:0:192.168.1.1 → normalized [::ffff:0:c0a8:101] (leading-zero hextet bypass)
  await assertRejects(() => assertSafeUrl('http://[::ffff:0:192.168.1.1]/'))
  // ::ffff:0:0:192.168.1.1 → normalized [::ffff:0:0:c0a8:101] (two leading-zero hextets)
  await assertRejects(() => assertSafeUrl('http://[::ffff:0:0:192.168.1.1]/'))
  // ::c0a8:101 — legacy IPv4-compatible form (= ::192.168.1.1)
  await assertRejects(() => assertSafeUrl('http://[::c0a8:101]/'))
})

Deno.test('ipv6 error messages contain hostname', async () => {
  try {
    await assertSafeUrl('http://[::1]/')
    throw new Error('should have thrown')
  } catch (e) {
    if (e instanceof Error && e.message.includes('blocked private')) {
      // expected
    } else {
      throw e
    }
  }
})

Deno.test('allow public ipv6', async () => {
  // 2606:4700:: (Cloudflare) is public
  const u = await assertSafeUrl('http://[2606:4700::1]/img.jpg')
  assertEquals(u.hostname, '[2606:4700::1]')
})

Deno.test('allow public', async () => {
  const u = await assertSafeUrl('https://i.pximg.net/img.jpg')
  assertEquals(u.hostname, 'i.pximg.net')
})

Deno.test('block non-http protocol', async () => {
  await assertRejects(() => assertSafeUrl('file:///etc/passwd'))
})

Deno.test('isPrivateIp blocks IPv4-mapped / NAT64 / 6to4 and reserved ranges from DNS results', () => {
  for (const ip of [
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:0:7f00:1',
    '::ffff:192.168.1.1',
    '::ffff:c0a8:101',
    '::c0a8:101',
    '64:ff9b::7f00:1',
    '2002:7f00:1::',
    '2002:c0a8:101::',
    '127.0.0.1',
    '10.0.0.1',
    '100.64.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '192.168.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '255.255.255.255',
    'fc00::1',
    'fd00::1',
    'fe80::1',
    'ff02::1',
  ]) {
    assertEquals(isPrivateIp(ip), true, `${ip} should be private`)
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1', '2001:4860:4860::8888', '::ffff:8.8.8.8']) {
    assertEquals(isPrivateIp(ip), false, `${ip} should be public`)
  }
  assertEquals(isPrivateHostname('127.0.0.1'), true)
  assertEquals(isPrivateHostname('[::ffff:127.0.0.1]'), true)
  assertEquals(isPrivateHostname('example.com'), false)
})

Deno.test('safeFetch validates redirect targets and never follows to private/metadata hosts', async () => {
  const originalFetch = globalThis.fetch
  let calls = 0
  globalThis.fetch = (async () => {
    calls++
    return new Response(null, {
      status: 302,
      headers: { location: 'http://127.0.0.1:3021/internal' },
    })
  }) as typeof fetch
  try {
    await assertRejects(() => safeFetch('https://example.com/redirect'), Error, 'blocked private')
    assertEquals(calls, 1, 'redirect target must not be fetched')
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('safeFetch rejects redirects to blocked ip-echo hosts', async () => {
  const originalFetch = globalThis.fetch
  let calls = 0
  globalThis.fetch = (async () => {
    calls++
    return new Response(null, {
      status: 302,
      headers: { location: 'https://httpbin.org/ip' },
    })
  }) as typeof fetch
  try {
    await assertRejects(() => safeFetch('https://example.com/redirect'), Error, 'blocked ip-echo domain')
    assertEquals(calls, 1)
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('safeFetch strips credential headers on cross-origin redirects', async () => {
  const originalFetch = globalThis.fetch
  let calls = 0
  let secondHeaders = new Headers()
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    calls++
    if (calls === 1) {
      return new Response(null, {
        status: 302,
        headers: { location: 'https://8.8.8.8/next' },
      })
    }
    secondHeaders = new Headers(init?.headers)
    return new Response('ok', { status: 200 })
  }) as typeof fetch
  try {
    const res = await safeFetch('https://example.com/start', {
      headers: {
        Cookie: 'PHPSESSID=secret',
        Authorization: 'Bearer secret',
        'x-auth': 'PHPSESSID=secret',
        'x-custom': 'keep-me',
      },
    })
    assertEquals(res.status, 200)
    assertEquals(calls, 2)
    assertEquals(secondHeaders.get('cookie'), null)
    assertEquals(secondHeaders.get('authorization'), null)
    assertEquals(secondHeaders.get('x-auth'), null)
    assertEquals(secondHeaders.get('x-custom'), 'keep-me')
  } finally {
    globalThis.fetch = originalFetch
  }
})
