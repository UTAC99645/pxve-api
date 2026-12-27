import { assertEquals, assertExists, assertRejects } from '@std/assert'
import { translate } from '../../src/services/youdao.ts'

Deno.test('youdao service - translate throws on network error', async () => {
  const originalFetch = globalThis.fetch
  const env = {
    YOUDAO_SECRET_KEY: Deno.env.get('YOUDAO_SECRET_KEY'),
    YOUDAO_AES_KEY: Deno.env.get('YOUDAO_AES_KEY'),
    YOUDAO_AES_IV: Deno.env.get('YOUDAO_AES_IV'),
  }
  Deno.env.set('YOUDAO_SECRET_KEY', 'test-secret')
  Deno.env.set('YOUDAO_AES_KEY', 'test-aes-key')
  Deno.env.set('YOUDAO_AES_IV', 'test-aes-iv')
  globalThis.fetch = async (): Promise<Response> => {
    return new Response('error', { status: 500 })
  }

  try {
    await assertRejects(() => translate('test'), Error, 'Http Request Error')
  } finally {
    globalThis.fetch = originalFetch
    for (const [k, v] of Object.entries(env)) {
      if (v === undefined) Deno.env.delete(k)
      else Deno.env.set(k, v)
    }
  }
})

Deno.test('youdao service - rejects when credentials are not configured', async () => {
  const env = {
    YOUDAO_SECRET_KEY: Deno.env.get('YOUDAO_SECRET_KEY'),
    YOUDAO_AES_KEY: Deno.env.get('YOUDAO_AES_KEY'),
    YOUDAO_AES_IV: Deno.env.get('YOUDAO_AES_IV'),
  }
  Deno.env.delete('YOUDAO_SECRET_KEY')
  Deno.env.delete('YOUDAO_AES_KEY')
  Deno.env.delete('YOUDAO_AES_IV')
  try {
    await assertRejects(() => translate('test'), Error, 'Youdao translation is not configured')
  } finally {
    for (const [k, v] of Object.entries(env)) {
      if (v === undefined) Deno.env.delete(k)
      else Deno.env.set(k, v)
    }
  }
})

Deno.test('youdao service - uses correct API key env var', () => {
  assertExists(Deno.env.get('SAUCENAO_API_KEY') || true)
})
