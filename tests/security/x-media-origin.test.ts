import { assertEquals, assertRejects } from '@std/assert'
import { assertAllowedXUrl, XClientTransaction } from '../../src/services/x-media/transaction.ts'

Deno.test('x-media - assertAllowedXUrl only allows X/Twitter hosts over https', () => {
  assertEquals(assertAllowedXUrl('https://x.com/i/api/graphql/x').hostname, 'x.com')
  assertEquals(assertAllowedXUrl('https://abs.twimg.com/responsive-web/client-web/ondemand.s.a.js').hostname, 'abs.twimg.com')
  assertEquals(assertAllowedXUrl('https://twitter.com/x/migrate?tok=abc').hostname, 'twitter.com')
  for (const bad of [
    'https://evil.example/x',
    'http://x.com/plain',
    'https://x.com.evil.example/i/api',
    'https://evilx.com/',
    'javascript:alert(1)',
  ]) {
    let threw = false
    try {
      assertAllowedXUrl(bad)
    } catch {
      threw = true
    }
    assertEquals(threw, true, `${bad} must be rejected`)
  }
})

Deno.test('x-media - transaction init refuses to follow HTTP redirects off-host', async () => {
  let calls = 0
  const impl = ((_input: string | URL | Request, _init?: RequestInit) => {
    calls++
    return Promise.resolve(
      new Response(null, { status: 302, headers: { location: 'https://evil.example/steal' } })
    )
  }) as typeof fetch
  await assertRejects(
    () => XClientTransaction.create({ fetchImpl: impl }),
    Error,
    'Unexpected redirect'
  )
  assertEquals(calls, 1)
})
