import type { MiddlewareHandler } from 'hono'
import { GET_API_TOKEN } from '@lib/const.ts'
import { hasValidGatewayToken } from '@lib/gateway-auth.ts'

const EXACT_WHITELIST = ['/docs', '/swagger', '/openapi.json', '/openapi-hibiapi.json', '/robots.txt', '/favicon.ico']
const PREFIX_WHITELIST = ['/docs', '/swagger']

function isWhitelisted(pathname: string): boolean {
  if (EXACT_WHITELIST.includes(pathname)) return true
  return PREFIX_WHITELIST.some(p => pathname.startsWith(p + '/'))
}

export function optionalAuth(): MiddlewareHandler {
  return async (c, next) => {
    if (!GET_API_TOKEN()) return await next()
    if (isWhitelisted(new URL(c.req.url).pathname)) return await next()
    // `Authorization` 可能需要留给上游（如 /pixiv-app-api/* 代理转发 Pixiv access token），
    // 因此网关 token 也可通过专用旁路头 `X-Api-Token` 携带；旁路头不会被转发到上游。
    if (hasValidGatewayToken(c.req.raw)) return await next()
    return c.json({ error: 'Unauthorized' }, 401)
  }
}
