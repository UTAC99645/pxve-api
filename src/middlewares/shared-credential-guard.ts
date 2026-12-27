import type { Context, MiddlewareHandler } from 'hono'
import { getCookie } from 'hono/cookie'
import { requestMayUseServerCredentials } from '@lib/gateway-auth.ts'
import { hasXMediaServerCookies } from '@services/x-media/cookies.ts'

export type ServerCredentialKind =
  | 'pixivCookie' // server PIXIV_COOKIE only (pixiv-web-api, novel translate, …)
  | 'pixivNowCookie' // PIXIV_COOKIE used as GET fallback; client x-auth/PHPSESSID may replace it
  | 'pixivToken' // PIXIV_ACCOUNT_TOKEN / ALTS
  | 'saucenao'
  | 'silicon'
  | 'youdao'
  | 'xMedia'
  | 'gelbooru'

function hasPixivAccountToken(): boolean {
  return Boolean(
    Deno.env.get('PIXIV_ACCOUNT_TOKEN')?.trim() ||
      Deno.env.get('PIXIV_ACCOUNT_TOKEN_ALTS')?.trim()
  )
}

function isServerCredentialConfigured(kind: ServerCredentialKind): boolean {
  switch (kind) {
    case 'pixivCookie':
    case 'pixivNowCookie':
      return Boolean(Deno.env.get('PIXIV_COOKIE')?.trim())
    case 'pixivToken':
      return hasPixivAccountToken()
    case 'saucenao':
      return Boolean(Deno.env.get('SAUCENAO_API_KEY')?.trim())
    case 'silicon':
      return Boolean(Deno.env.get('SILICONClOUD_APT_KEY')?.trim())
    case 'youdao':
      return Boolean(
        Deno.env.get('YOUDAO_SECRET_KEY')?.trim() &&
          Deno.env.get('YOUDAO_AES_KEY')?.trim() &&
          Deno.env.get('YOUDAO_AES_IV')?.trim()
      )
    case 'xMedia':
      return hasXMediaServerCookies()
    case 'gelbooru':
      return Boolean(
        Deno.env.get('GELBOORU_API_KEY')?.trim() && Deno.env.get('GELBOORU_USER_ID')?.trim()
      )
  }
}

/**
 * Gate routes that would consume server-side shared credentials.
 *
 * Highest-security default: if a server credential is configured but the
 * gateway has no API_TOKEN, unauthenticated requests are refused (unless the
 * operator explicitly sets ALLOW_PUBLIC_SHARED_CREDENTIALS=1). Routes that
 * accept per-user credentials (pixiv-now) are exempt when the caller supplies
 * their own x-auth / PHPSESSID cookie.
 */
export function sharedCredentialGuard(
  kinds: ServerCredentialKind[] | ((c: Context) => ServerCredentialKind[])
): MiddlewareHandler {
  return async (c, next) => {
    const requested = typeof kinds === 'function' ? kinds(c) : kinds
    const active = requested.filter(isServerCredentialConfigured)
    if (active.length === 0) return await next()

    if (active.every(k => k === 'pixivNowCookie')) {
      const hasClientCredential = Boolean(c.req.header('x-auth') || getCookie(c, 'PHPSESSID'))
      // `_anon=1` explicitly requests an anonymous call that never falls back to the server cookie.
      if (hasClientCredential || c.req.query('_anon') === '1') return await next()
    }

    if (requestMayUseServerCredentials(c.req.raw)) return await next()

    return c.json(
      {
        error:
          'Server-side shared credentials are disabled for unauthenticated clients. Configure API_TOKEN or explicitly set ALLOW_PUBLIC_SHARED_CREDENTIALS=1.',
      },
      403
    )
  }
}
