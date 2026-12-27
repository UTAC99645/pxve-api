import { assertEquals, assertExists } from '@std/assert'
import PixivApi from '../../src/lib/pixiv-api.ts'

Deno.test('PixivApi - initialization', () => {
  const api = new PixivApi()
  assertEquals(typeof api, 'object')
})

Deno.test('PixivApi - basic structure', () => {
  const api = new PixivApi()
  assertEquals(api instanceof PixivApi, true)
  assertEquals(typeof api.illustDetail, 'function')
  assertEquals(typeof api.userDetail, 'function')
})

Deno.test('PixivApi - constructor accepts auth object', () => {
  const auth = { access_token: 'test_token', refresh_token: 'refresh_token' }
  const api = new PixivApi(auth)
  assertEquals(api.auth, auth)
})

Deno.test('PixivApi - has expected API methods', () => {
  const api = new PixivApi()
  const expectedMethods = [
    'illustDetail',
    'userDetail',
    'searchIllust',
    'userIllusts',
    'illustComments',
    'ugoiraMetaData',
    'novelDetail',
    'illustRanking',
    'bookmarkIllust',
    'logout',
  ]
  for (const method of expectedMethods) {
    assertEquals(typeof api[method as keyof typeof api], 'function', `Method ${method} should exist`)
  }
})

Deno.test('PixivApi - setLanguage updates headers', () => {
  const api = new PixivApi()
  api.setLanguage('ja-JP')
  assertEquals(api.headers['Accept-Language'], 'ja-JP')
})

Deno.test('PixivApi - getDefaultHeaders returns headers with hash', () => {
  const api = new PixivApi()
  const headers = api.getDefaultHeaders()
  assertExists(headers['X-Client-Time'])
  assertExists(headers['X-Client-Hash'])
  assertEquals(headers['App-OS'], 'Android')
})

Deno.test('PixivApi - logout clears auth', () => {
  const api = new PixivApi({ access_token: 'test_token' })
  api.logout()
  assertEquals(api.auth, null)
})

Deno.test('PixivApi - _loginExpired getter', () => {
  const api = new PixivApi()
  api._expireTime = Date.now() / 1000 + 120
  assertEquals(api._loginExpired, false)
  api._expireTime = Date.now() / 1000 - 120
  assertEquals(api._loginExpired, true)
})

Deno.test('PixivApi - illustDetail requires id', async () => {
  const api = new PixivApi()
  try {
    await api.illustDetail('')
    throw new Error('Should have thrown')
  } catch (e) {
    assertEquals(e instanceof Error, true)
    assertEquals((e as Error).message, 'illust_id required')
  }
})

Deno.test('PixivApi - userDetail requires id', async () => {
  const api = new PixivApi()
  try {
    await api.userDetail('')
    throw new Error('Should have thrown')
  } catch (e) {
    assertEquals(e instanceof Error, true)
    assertEquals((e as Error).message, 'user_id required')
  }
})

Deno.test('PixivApi - searchIllust requires word', async () => {
  const api = new PixivApi()
  try {
    await api.searchIllust('', {})
    throw new Error('Should have thrown')
  } catch (e) {
    assertEquals(e instanceof Error, true)
    assertEquals((e as Error).message, 'word required')
  }
})

Deno.test('PixivApi - requestUrl requires url', async () => {
  const api = new PixivApi()
  try {
    await api.requestUrl('')
    throw new Error('Should have thrown')
  } catch (e) {
    assertEquals(e instanceof Error, true)
    assertEquals((e as Error).message, 'url cannot be empty')
  }
})

Deno.test('PixivApi - switchRefreshToken rotates primary and alts without dropping token', async () => {
  const originalFetch = globalThis.fetch
  const prevToken = Deno.env.get('PIXIV_ACCOUNT_TOKEN')
  const prevAlts = Deno.env.get('PIXIV_ACCOUNT_TOKEN_ALTS')
  const issuedTokens: string[] = []

  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const body = init?.body instanceof URLSearchParams ? init.body : new URLSearchParams(String(init?.body ?? ''))
    issuedTokens.push(body.get('refresh_token') || '')
    return new Response(
      JSON.stringify({
        response: { access_token: 'access', refresh_token: body.get('refresh_token'), expires_in: 3600 },
      }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    )
  }) as typeof fetch

  try {
    Deno.env.set('PIXIV_ACCOUNT_TOKEN', 'primary-token')
    Deno.env.set('PIXIV_ACCOUNT_TOKEN_ALTS', 'alt-token-1,alt-token-2')
    const api = new PixivApi()
    assertEquals(api.token, 'primary-token')

    await api.switchRefreshToken()
    assertEquals(api.token, 'alt-token-1')
    await api.switchRefreshToken()
    assertEquals(api.token, 'alt-token-2')
    await api.switchRefreshToken()
    assertEquals(api.token, 'primary-token')
    assertEquals(issuedTokens, ['alt-token-1', 'alt-token-2', 'primary-token'])

    // No alt tokens configured: must keep the primary token and force-refresh it.
    Deno.env.delete('PIXIV_ACCOUNT_TOKEN_ALTS')
    const solo = new PixivApi()
    await solo.switchRefreshToken()
    assertEquals(solo.token, 'primary-token')
    assertEquals(issuedTokens.at(-1), 'primary-token')
  } finally {
    globalThis.fetch = originalFetch
    if (prevToken === undefined) Deno.env.delete('PIXIV_ACCOUNT_TOKEN')
    else Deno.env.set('PIXIV_ACCOUNT_TOKEN', prevToken)
    if (prevAlts === undefined) Deno.env.delete('PIXIV_ACCOUNT_TOKEN_ALTS')
    else Deno.env.set('PIXIV_ACCOUNT_TOKEN_ALTS', prevAlts)
  }
})
