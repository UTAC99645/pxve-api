import { Hono } from 'hono'
import { assertEquals } from '@std/assert'
import { cache } from '../../src/middlewares/cache.ts'

Deno.test('cache middleware - authenticated and sensitive requests are never stored', async () => {
  const cacheName = `test-auth-cache-${crypto.randomUUID()}`
  const app = new Hono()
  app.use('*', cache({ cacheName, cacheControl: 'max-age=600' }))
  let count = 0
  app.get('/resource', c => {
    count++
    return c.text(`response-${count}`)
  })

  try {
    const authRes = await app.request('https://api.example.com/resource', {
      headers: { authorization: 'Bearer user-secret' },
    })
    assertEquals(authRes.status, 200)
    assertEquals(authRes.headers.get('x-cache'), 'BYPASS')
    assertEquals(await authRes.text(), 'response-1')

    const sensitiveRes = await app.request('https://api.example.com/resource?api_key=secret')
    assertEquals(sensitiveRes.status, 200)
    assertEquals(sensitiveRes.headers.get('x-cache'), 'BYPASS')
    assertEquals(await sensitiveRes.text(), 'response-2')

    const store = await caches.open(cacheName)
    assertEquals((await store.keys()).length, 0, 'credentialed responses must not be persisted')

    const anonRes = await app.request('https://api.example.com/resource')
    assertEquals(await anonRes.text(), 'response-3')
    assertEquals(anonRes.headers.get('x-cache'), 'MISS')

    const hitRes = await app.request('https://api.example.com/resource')
    assertEquals(await hitRes.text(), 'response-3')
    assertEquals(hitRes.headers.get('x-cache'), 'HIT')
  } finally {
    await caches.delete(cacheName)
    await caches.delete(`${cacheName}:metadata`)
  }
})
