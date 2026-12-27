// @ts-types="npm:@types/qs"
import { stringify } from 'qs'
import { parseCookie } from 'cookie'
import type { CheerioAPI } from 'cheerio'
import { PIXIV_COOKIE, UA_HEADER } from '@lib/const.ts'

const PIXIV_ORIGIN = 'https://www.pixiv.net'

export function objectToQueryString(queryParameters?: Record<string, any>) {
  if (!queryParameters) return ''
  return '?' + stringify(queryParameters, { arrayFormat: 'repeat' })
}

/** Reject ASCII control characters (NUL..US, DEL) that could break header/URL parsing. */
export function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return true
  }
  return false
}

/**
 * Resolve a pixiv-relative path and guarantee it stays on www.pixiv.net.
 *
 * Rejects protocol-relative paths (`//evil.example/x.php`) which `new URL()`
 * would otherwise resolve to an arbitrary host and leak `PIXIV_COOKIE` to.
 */
export function resolvePixivUrl(path: string): URL {
  if (
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    path.startsWith('//') ||
    path.includes('\\') ||
    /%2f|%5c/i.test(path) ||
    hasControlChars(path)
  ) {
    throw new Error('Invalid pixiv path')
  }
  const url = new URL(path, PIXIV_ORIGIN)
  if (url.origin !== PIXIV_ORIGIN || url.username || url.password) {
    throw new Error('Invalid pixiv path')
  }
  return url
}

export async function request({
  method = 'get',
  path = '/',
  params,
  data,
  headers = {},
  specHeaders = {},
  returnText = false,
}: {
  method?: string
  path?: string
  params?: Record<string, any>
  data?: any
  headers?: Record<string, string>
  specHeaders?: Record<string, string>
  returnText?: boolean
}) {
  const url = resolvePixivUrl(path)
  const cookies = parseCookie(headers.cookie || '')

  // Copy so deleting `_anon` never mutates the caller's query object.
  const queryParams = { ...(params || {}) }
  let isAnon = false
  if (queryParams._anon === '1') {
    isAnon = true
    delete queryParams._anon
  }

  const reqUrl = url.href + objectToQueryString(queryParams)
  const config: Record<string, any> = {
    method,
    body: data,
    // 禁止自动跟随上游重定向：避免 Cookie / CSRF 凭证被重定向到非 pixiv 主机
    redirect: 'manual',
    headers: {
      'accept': 'application/json',
      'accept-language': 'zh-CN,zh;q=0.9',
      'accept-charset': 'UTF-8',
      ...UA_HEADER,

      // ↓ Keep these headers
      'host': 'www.pixiv.net',
      'origin': 'https://www.pixiv.net',
      'referer': 'https://www.pixiv.net/',

      ...specHeaders,
    },
  }

  // 凭证优先级：x-auth > 客户端自带 cookie > 服务器 cookie（仅匿名只读兜底）
  if (headers['x-auth']) {
    config.headers.cookie = headers['x-auth']
  } else if (cookies.PHPSESSID) {
    config.headers.cookie = headers.cookie
  } else if (!isAnon && PIXIV_COOKIE && url.origin === PIXIV_ORIGIN) {
    config.headers.cookie = PIXIV_COOKIE
  }

  if (headers['content-type']) {
    config.headers['content-type'] = headers['content-type']
  }

  if (headers['x-csrf-token'] || cookies.CSRFTOKEN) {
    config.headers['x-csrf-token'] = headers['x-csrf-token'] || cookies.CSRFTOKEN
  }

  const resp = await fetch(reqUrl, config)
  if (resp.status >= 300 && resp.status < 400) {
    await resp.body?.cancel().catch(() => {})
    throw new Error('Unexpected redirect from pixiv')
  }
  if (!resp.ok) {
    throw new Error('Response not ok.')
  }

  const resData = await resp[returnText ? 'text' : 'json']()
  return {
    data: resData?.body || resData,
  }
}

export async function getSessionUserMeta(html: string) {
  const { load } = await import('cheerio')
  const $ = load(html)
  const $legacyGlobalMeta = $('meta[name="global-data"]')
  const $nextDataScript = $('script#__NEXT_DATA__')

  let meta
  if ($legacyGlobalMeta.length > 0) {
    meta = resolveLegacyGlobalMeta($)
  } else if ($nextDataScript.length > 0) {
    meta = resolveNextData($)
  } else {
    throw new Error('未知的元数据类型')
  }

  return meta
}

function resolveLegacyGlobalMeta($: CheerioAPI) {
  const $meta = $('meta[name="global-data"]')
  if ($meta.length === 0 || !$meta.attr('content')) {
    throw new Error('无效的用户密钥')
  }

  let meta
  try {
    meta = JSON.parse($meta.attr('content')!)
  } catch (error) {
    throw new Error('解析元数据时出错')
  }

  if (!meta.userData) {
    throw new Error('无法获取登录状态')
  }

  return {
    userData: meta.userData,
    token: meta.token || '',
  }
}

function resolveNextData($: CheerioAPI) {
  const $nextDataScript = $('script#__NEXT_DATA__')
  if ($nextDataScript.length === 0) {
    throw new Error('无法获取元数据')
  }

  let nextData
  let preloadState
  try {
    nextData = JSON.parse($nextDataScript.text())
    preloadState = JSON.parse(nextData?.props?.pageProps?.serverSerializedPreloadedState)
  } catch (error) {
    throw new Error('解析元数据时出错')
  }

  const userData = preloadState?.userData?.self
  if (!userData) {
    throw new Error('意料外的元数据')
  }

  const token = preloadState?.api?.token || ''
  return { userData, token }
}
