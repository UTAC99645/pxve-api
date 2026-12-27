import { Hono } from 'hono'
import { assertEquals, assertExists } from '@std/assert'
import { lightweightEtag } from '../../src/middlewares/etag.ts'

Deno.test('lightweightEtag - adds ETag and returns 304 for JSON', async () => {
  const app = new Hono()
  app.use('*', lightweightEtag())
  app.get('/json', c => c.json({ ok: true }))

  const first = await app.request('https://api.example.com/json')
  const etag = first.headers.get('etag')
  assertExists(etag)

  const second = await app.request('https://api.example.com/json', {
    headers: { 'if-none-match': etag! },
  })
  assertEquals(second.status, 304)
  assertEquals(await second.text(), '')
})

Deno.test('lightweightEtag - skips binary image responses', async () => {
  const app = new Hono()
  app.use('*', lightweightEtag())
  app.get('/img', c => c.body(new Uint8Array([1, 2, 3]), 200, { 'Content-Type': 'image/png' }))

  const res = await app.request('https://api.example.com/img')
  assertEquals(res.status, 200)
  assertEquals(res.headers.get('etag'), null)
  assertEquals((await res.arrayBuffer()).byteLength, 3)
})
