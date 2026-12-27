import crypto from 'node:crypto'
import { GET_API_TOKEN } from '@lib/const.ts'

/**
 * Constant-time string equality: hashing both sides first keeps the comparison
 * time independent of the secret's length (and avoids a length short-circuit).
 */
function safeEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const ha = crypto.createHash('sha256').update(a).digest()
  const hb = crypto.createHash('sha256').update(b).digest()
  return crypto.timingSafeEqual(ha, hb)
}

/**
 * Whether the request carries a valid gateway token. Returns true when no
 * API_TOKEN is configured (gateway auth disabled).
 */
export function hasValidGatewayToken(req: Request): boolean {
  const token = GET_API_TOKEN()
  if (!token) return true
  const auth = req.headers.get('authorization') ?? ''
  const apiToken = (req.headers.get('x-api-token') ?? '').replace(/^Bearer\s+/i, '').trim()
  return safeEqual(auth, `Bearer ${token}`) || safeEqual(apiToken, token)
}

/**
 * Whether this request may consume server-side shared credentials
 * (PIXIV_COOKIE / PIXIV_ACCOUNT_TOKEN / SAUCENAO_API_KEY / SILICONClOUD_APT_KEY /
 * X_MEDIA_COOKIES …).
 *
 * - API_TOKEN configured: only requests authenticated with that token may use them.
 * - API_TOKEN unset: denied by default; operators can explicitly opt in with
 *   ALLOW_PUBLIC_SHARED_CREDENTIALS=1 (not recommended on public deployments).
 */
export function requestMayUseServerCredentials(req: Request): boolean {
  const token = GET_API_TOKEN()
  if (token) return hasValidGatewayToken(req)
  return Deno.env.get('ALLOW_PUBLIC_SHARED_CREDENTIALS') === '1'
}
