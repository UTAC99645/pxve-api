import { assertEquals } from '@std/assert'
import { illuminartyImageAnalysis } from '../../src/services/illuminarty.ts'

function getRequestHeaders(input: RequestInfo | URL, init?: RequestInit): Headers {
  if (init?.headers) return new Headers(init.headers)
  if (input instanceof Request) return new Headers(input.headers)
  return new Headers()
}

Deno.test('illuminarty service - calls correct API endpoint', async () => {
  const originalFetch = globalThis.fetch
  let capturedUrl = ''

  globalThis.fetch = async (input: RequestInfo | URL): Promise<Response> => {
    capturedUrl = input instanceof Request ? input.url : input.toString()
    return new Response('mock', { status: 200 })
  }

  try {
    await illuminartyImageAnalysis('https://example.com/image.jpg')
    assertEquals(capturedUrl, 'https://app.illuminarty.ai/api/analysis/image')
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('illuminarty service - sends form data with file', async () => {
  const originalFetch = globalThis.fetch
  let capturedBody: unknown = null

  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    // hono/proxy passes the request as a Request object, so the body can live there.
    capturedBody = init?.body ?? (input instanceof Request ? input.body : null)
    return new Response('mock', { status: 200 })
  }

  try {
    await illuminartyImageAnalysis('https://example.com/image.jpg')
    assertEquals(capturedBody !== null && capturedBody !== undefined, true)
  } finally {
    globalThis.fetch = originalFetch
  }
})

Deno.test('illuminarty service - includes required headers', async () => {
  const originalFetch = globalThis.fetch
  let capturedOrigin = ''
  let capturedReferer = ''

  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const headers = getRequestHeaders(input, init)
    capturedOrigin = headers.get('Origin') || ''
    capturedReferer = headers.get('Referer') || ''
    return new Response('mock', { status: 200 })
  }

  try {
    await illuminartyImageAnalysis('https://example.com/image.jpg')
    assertEquals(capturedOrigin, 'https://app.illuminarty.ai')
    assertEquals(capturedReferer, 'https://app.illuminarty.ai/')
  } finally {
    globalThis.fetch = originalFetch
  }
})
