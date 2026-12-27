import type { MiddlewareHandler } from 'hono'
import { isbot } from 'isbot'
import { GET_ACCEPT_DOMAINS, UA_BLACKLIST } from '@lib/const.ts'

// Warn once at module load time if no explicit cross-origin allowlist is configured
if (!GET_ACCEPT_DOMAINS().length) {
  console.warn('[blocker] ACCEPT_DOMAINS empty: cross-origin requests disabled (same-origin only)')
}

function isSameOrigin(origin: string, requestHost?: string): boolean {
  if (!requestHost) return false
  try {
    return new URL(origin).host.toLowerCase() === requestHost.toLowerCase()
  } catch {
    return false
  }
}

/**
 * Precise origin matching: exact hostname match or wildcard (*.domain) endsWith.
 * Empty ACCEPT_DOMAINS defaults to same-origin only (cross-origin is denied).
 * Set CORS_ALLOW_ALL=1 or include `*` in ACCEPT_DOMAINS to explicitly opt into
 * allowing every origin (dangerous: combined with credentials this reflects any Origin).
 */
export function isAllowedOrigin(origin: string, requestHost?: string): boolean {
  const list = GET_ACCEPT_DOMAINS()
  if (Deno.env.get('CORS_ALLOW_ALL') === '1' || list.includes('*')) return true
  if (!list.length) return isSameOrigin(origin, requestHost)
  try {
    const h = new URL(origin).hostname.toLowerCase()
    return list.some(d => {
      const domain = d.toLowerCase()
      return domain.startsWith('*.') ? h === domain.slice(2) || h.endsWith(domain.slice(1)) : h === domain
    })
  } catch {
    return false
  }
}

function isAccepted(path: string, ua?: string, origin?: string, referer?: string, requestHost?: string): boolean {
  if (path === '/favicon.ico' || path === '/robots.txt') return true

  if (!ua) return false
  if (ua.includes('Uptime')) return true
  if (isbot(ua)) return false

  ua = ua.toLowerCase()
  if (UA_BLACKLIST.some(e => ua.includes(e.toLowerCase()))) {
    return false
  }

  const originOk = !origin || isAllowedOrigin(origin, requestHost)
  const refererOk = !referer || isAllowedOrigin(referer, requestHost)

  return originOk && refererOk
}

export function blocker(): MiddlewareHandler {
  return async (ctx, next) => {
    const ua = ctx.req.header('User-Agent')
    const origin = ctx.req.header('Origin')
    const referer = ctx.req.header('Referer')
    const requestHost = ctx.req.header('host')

    if (isAccepted(ctx.req.path, ua, origin, referer, requestHost)) {
      await next()
      return
    }

    return ctx.json({ error: 'Forbidden' }, 403)
  }
}
