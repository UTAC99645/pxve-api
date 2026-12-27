const METADATA_HOSTS = ['169.254.169.254', 'metadata.google.internal', '100.100.100.200']

/**
 * Built-in blocklist of IP-echo / request-echo services.
 *
 * Routes that fetch user-supplied URLs (CORS proxy, /api/webp/, saucenao,
 * illuminarty, ugoira…) forward requests from THIS server, so the remote
 * target sees the server's own egress IP. Allowing users to proxy an IP-echo
 * service (e.g. /proxy/https://httpbin.org/ip) turns the API into a public
 * oracle disclosing that IP — a problem when the origin sits behind a CDN or
 * runs on a home connection. This list is best-effort defense in depth (an
 * attacker-controlled domain can never be fully blocked here); combine it
 * with PROXY_ALLOW_DOMAINS for real isolation.
 * Set PROXY_ALLOW_IP_ECHO=1 to disable this built-in list.
 */
const IP_ECHO_BLOCKLIST = [
  // Generic HTTP echo / request-inspection services (reflect the caller's IP)
  'httpbin.org',
  'httpstat.us',
  'postman-echo.com',
  'webhook.site',
  // Dedicated IP echo / lookup services
  'canhazip.com',
  'checkip.amazonaws.com',
  'checkip.dyndns.com',
  'checkip.dyndns.org',
  'cip.cc',
  'geojs.io',
  'icanhazip.com',
  'ident.me',
  'ifconfig.co',
  'ifconfig.me',
  'ip-api.com',
  'ip.3322.net',
  'ip111.cn',
  'ip138.com',
  'ip.cn',
  'ip.sb',
  'ip.im',
  'ipshu.com',
  'ip2location.io',
  'ipapi.co',
  'ipapi.com',
  'ipcheck.ing',
  'ipdata.co',
  'ipgeolocation.io',
  'ipify.org',
  'ipinfo.io',
  'ipinfo.tw',
  'ipip.net',
  'ipecho.net',
  'ipwho.is',
  'ipwhois.app',
  'myexternalip.com',
  'myip.com',
  'seeip.org',
  'whatismyip.com',
  'whatismyipaddress.com',
  'wtfismyip.com',
]

/** Match a hostname against IP_ECHO_BLOCKLIST: exact entry or any subdomain (api.ipify.org → ipify.org). */
function isIpEchoHost(hostname: string): boolean {
  const h = hostname.toLowerCase()
  return IP_ECHO_BLOCKLIST.some(d => h === d || h.endsWith(`.${d}`))
}

const DNS_CACHE_TTL_MS = 60_000
const DNS_TIMEOUT_MS = 2_000

/** DNS resolution cache: hostname → { ips: string[], expiresAt: number } (LRU, max 1000 entries) */
const dnsCache = new Map<string, { ips: string[]; expiresAt: number }>()
const DNS_CACHE_MAX_SIZE = 1000

function parseIPv4Bytes(ip: string): [number, number, number, number] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (!m) return null
  const parts = m.slice(1).map(Number)
  if (parts.some(p => p > 255)) return null
  return parts as [number, number, number, number]
}

function isPrivateIPv4Bytes(p: [number, number, number, number]): boolean {
  const [a, b, c] = p
  return (
    a === 0 || // 0.0.0.0/8 "this network"
    a === 10 || // 10.0.0.0/8 private
    a === 127 || // 127.0.0.0/8 loopback
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 CGNAT
    (a === 169 && b === 254) || // 169.254.0.0/16 link-local / metadata
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 private
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // 192.0.2.0/24 TEST-NET-1
    (a === 192 && b === 88 && c === 99) || // 192.88.99.0/24 6to4 relay anycast
    (a === 192 && b === 168) || // 192.168.0.0/16 private
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 benchmarking
    (a === 198 && b === 51 && c === 100) || // 198.51.100.0/24 TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // 203.0.113.0/24 TEST-NET-3
    a >= 224 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
  )
}

/**
 * Parse an IPv6 address (with optional brackets / zone id / embedded IPv4)
 * into 16 bytes. Returns null for invalid input.
 */
function parseIPv6Bytes(input: string): Uint8Array | null {
  let s = input.trim().toLowerCase()
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1)
  const zoneIdx = s.indexOf('%')
  if (zoneIdx !== -1) s = s.slice(0, zoneIdx)
  if (!s.includes(':')) return null

  // Convert trailing embedded IPv4 (e.g. ::ffff:127.0.0.1) to two hex groups.
  const lastColon = s.lastIndexOf(':')
  const tail = s.slice(lastColon + 1)
  if (tail.includes('.')) {
    const v4 = parseIPv4Bytes(tail)
    if (!v4) return null
    const hex = `${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`
    s = s.slice(0, lastColon + 1) + hex
  }

  const parseHalf = (half: string): number[] | null => {
    if (half === '') return []
    const parts = half.split(':')
    if (parts.some(p => !/^[0-9a-f]{1,4}$/.test(p))) return null
    return parts.map(p => parseInt(p, 16))
  }

  const halves = s.split('::')
  if (halves.length > 2) return null
  let groups: number[]
  if (halves.length === 2) {
    const left = parseHalf(halves[0])
    const right = parseHalf(halves[1])
    if (!left || !right) return null
    const missing = 8 - left.length - right.length
    if (missing < 1) return null
    groups = [...left, ...Array(missing).fill(0), ...right]
  } else {
    const parsed = parseHalf(s)
    if (!parsed || parsed.length !== 8) return null
    groups = parsed
  }

  const bytes = new Uint8Array(16)
  groups.forEach((g, i) => {
    bytes[i * 2] = g >> 8
    bytes[i * 2 + 1] = g & 0xff
  })
  return bytes
}

function isPrivateIPv6Bytes(b: Uint8Array): boolean {
  const prefixZero = (start: number, end: number) => b.slice(start, end).every(x => x === 0)

  // ::/128 unspecified and ::1/128 loopback
  if (prefixZero(0, 15) && (b[15] === 0 || b[15] === 1)) return true

  // IPv4-mapped / non-canonical embedded IPv4 forms (::ffff:c0a8:101,
  // ::ffff:0:c0a8:101, ::ffff:0:0:c0a8:101, ...): prefix zeros, one ffff
  // hextet, optional zero hextets, then IPv4 in the final 32 bits.
  for (let i = 0; i < 6; i++) {
    if (b[i * 2] === 0xff && b[i * 2 + 1] === 0xff && prefixZero(0, i * 2) && prefixZero(i * 2 + 2, 12)) {
      return isPrivateIPv4Bytes([b[12], b[13], b[14], b[15]])
    }
  }

  // ::/96 deprecated IPv4-compatible addresses
  if (prefixZero(0, 12)) return isPrivateIPv4Bytes([b[12], b[13], b[14], b[15]])

  // 64:ff9b::/96 NAT64 — last 32 bits carry the IPv4 address
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && prefixZero(4, 12)) {
    return isPrivateIPv4Bytes([b[12], b[13], b[14], b[15]])
  }

  // 2002::/16 6to4 — bits 16..47 carry the IPv4 address
  if (b[0] === 0x20 && b[1] === 0x02) {
    return isPrivateIPv4Bytes([b[2], b[3], b[4], b[5]])
  }

  // fc00::/7 unique local
  if ((b[0] & 0xfe) === 0xfc) return true
  // fe80::/10 link-local
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true
  // ff00::/8 multicast
  if (b[0] === 0xff) return true

  // 2001:db8::/32 documentation
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true

  return false
}

function isPrivateIPLiteral(host: string): boolean {
  const v4 = parseIPv4Bytes(host)
  if (v4) return isPrivateIPv4Bytes(v4)
  if (host.includes(':')) {
    const v6 = parseIPv6Bytes(host)
    if (v6) return isPrivateIPv6Bytes(v6)
  }
  return false
}

/**
 * Check if a hostname (possibly bracketed IPv6 like "[::1]") is a private/reserved address.
 * Handles IPv4 private/reserved ranges, IPv6 loopback/unique-local/link-local,
 * IPv4-mapped, IPv4-compatible, NAT64 and 6to4 embedded IPv4 addresses.
 */
function isPrivateHost(hostname: string): boolean {
  const h = hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
  return isPrivateIPLiteral(h)
}

/** Check if an IP address string is private/reserved. Exported for tests. */
export function isPrivateIp(ip: string): boolean {
  return isPrivateIPLiteral(ip)
}

/** Exported for tests. */
export function isPrivateHostname(hostname: string): boolean {
  return isPrivateHost(hostname)
}

/**
 * Check whether a hostname is a literal IP (no DNS resolution needed).
 * Covers IPv4 dotted-quad and bracketed IPv6.
 */
function isLiteralIp(hostname: string): boolean {
  const h = hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
  // IPv4: four decimal groups
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true
  // IPv6: contains colon
  if (h.includes(':')) return true
  return false
}

/**
 * Resolve a hostname via DNS (A + AAAA) with timeout and cache.
 * Returns array of resolved IP strings. Throws on failure (block-on-error).
 */
async function resolveAndCheck(hostname: string): Promise<string[]> {
  const now = Date.now()
  const cached = dnsCache.get(hostname)
  if (cached && now < cached.expiresAt) {
    return cached.ips
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), DNS_TIMEOUT_MS)

  try {
    const [aRecords, aaaaRecords] = await Promise.all([
      Deno.resolveDns(hostname, 'A', { signal: controller.signal }).catch(() => [] as string[]),
      Deno.resolveDns(hostname, 'AAAA', { signal: controller.signal }).catch(() => [] as string[]),
    ])
    const ips = [...aRecords, ...aaaaRecords]
    if (ips.length === 0) {
      throw new Error(`DNS resolution returned no records: ${hostname}`)
    }
    dnsCache.set(hostname, { ips, expiresAt: now + DNS_CACHE_TTL_MS })
    // LRU eviction: remove oldest entries when cache exceeds limit
    if (dnsCache.size > DNS_CACHE_MAX_SIZE) {
      const oldestKey = dnsCache.keys().next().value
      if (oldestKey !== undefined) dnsCache.delete(oldestKey)
    }
    return ips
  } catch (err: unknown) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error(`DNS resolution timed out: ${hostname}`)
    }
    throw err
  } finally {
    clearTimeout(timer)
  }
}

export async function assertSafeUrl(input: string, opts?: { allowPrivate?: boolean }): Promise<URL> {
  const u = new URL(input)
  const allowPrivate = opts?.allowPrivate === true || Deno.env.get('PROXY_BLOCK_PRIVATE') === '0'
  if (!['http:', 'https:'].includes(u.protocol)) {
    throw new Error(`blocked protocol: ${u.protocol}`)
  }
  if (!allowPrivate && isPrivateHost(u.hostname)) {
    throw new Error(`blocked private: ${u.hostname}`)
  }
  if (METADATA_HOSTS.includes(u.hostname)) {
    throw new Error('blocked metadata')
  }
  const allow = Deno.env
    .get('PROXY_ALLOW_DOMAINS')
    ?.split(',')
    .map(s => s.trim())
    .filter(Boolean)
  if (allow?.length) {
    const ok = allow.some(d => (d.startsWith('*.') ? u.hostname.endsWith(d.slice(1)) : u.hostname === d))
    if (!ok) throw new Error(`blocked allowlist: ${u.hostname}`)
  }
  const block =
    Deno.env
      .get('PROXY_BLOCK_DOMAINS')
      ?.split(',')
      .map(s => s.trim())
      .filter(Boolean) ?? []
  if (block.some(d => (d.startsWith('*.') ? u.hostname.endsWith(d.slice(1)) : u.hostname === d))) {
    throw new Error(`blocked domain: ${u.hostname}`)
  }

  // Built-in IP-echo blocklist (see IP_ECHO_BLOCKLIST) — applies to every
  // assertSafeUrl caller so variant paths like /api/webp/ are covered too.
  if (Deno.env.get('PROXY_ALLOW_IP_ECHO') != '1' && isIpEchoHost(u.hostname)) {
    throw new Error(`blocked ip-echo domain: ${u.hostname}`)
  }

  // DNS resolution check for non-literal-IP hostnames (nip.io bypass prevention)
  if (!isLiteralIp(u.hostname)) {
    const resolvedIps = await resolveAndCheck(u.hostname)
    if (!allowPrivate) {
      for (const ip of resolvedIps) {
        if (isPrivateIp(ip)) {
          throw new Error(`blocked resolved private: ${ip} (via ${u.hostname})`)
        }
      }
    } else {
      // Even when private targets are allowed, block cloud metadata endpoints.
      for (const ip of resolvedIps) {
        if (METADATA_HOSTS.includes(ip)) {
          throw new Error(`blocked metadata: ${ip} (via ${u.hostname})`)
        }
      }
    }
  }

  return u
}

const REDIRECT_STATUSES = [301, 302, 303, 307, 308]

/**
 * Fetch a user-supplied URL safely:
 * - validates the initial URL and every redirect hop with `assertSafeUrl`
 * - uses `redirect: 'manual'` so the runtime never follows a redirect on its own
 *   (prevents 302 → 127.0.0.1 / metadata IP SSRF bypasses)
 */
export async function safeFetch(
  input: string | URL,
  init: RequestInit = {},
  opts: { allowPrivate?: boolean; maxRedirects?: number } = {}
): Promise<Response> {
  const allowPrivate = opts.allowPrivate === true || Deno.env.get('PROXY_BLOCK_PRIVATE') === '0'
  let current = await assertSafeUrl(input instanceof URL ? input.href : input, { allowPrivate })
  let method = (init.method ?? 'GET').toUpperCase()
  let body: BodyInit | null | undefined = init.body
  const headers = new Headers(init.headers)
  const maxRedirects = opts.maxRedirects ?? 5

  for (let redirects = 0; ; redirects++) {
    const res = await fetch(current, { ...init, method, body, headers, redirect: 'manual' })
    if (!REDIRECT_STATUSES.includes(res.status)) return res

    const location = res.headers.get('location')
    if (!location) return res
    await res.body?.cancel().catch(() => {})
    if (redirects >= maxRedirects) {
      throw new Error('Too many redirects')
    }

    const next = new URL(location, current)
    // 跨源重定向时丢弃凭证/会话类请求头，防止 Cookie、Authorization 等泄露给第三方主机
    if (next.origin !== current.origin) {
      for (const h of [
        'authorization',
        'cookie',
        'proxy-authorization',
        'x-api-token',
        'x-auth',
        'x-csrf-token',
      ]) {
        headers.delete(h)
      }
    }
    current = await assertSafeUrl(next.href, { allowPrivate })

    const rewriteToGet = res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')
    if (rewriteToGet) {
      method = 'GET'
      body = undefined
      headers.delete('content-type')
      headers.delete('content-length')
    } else if (body != null && typeof body !== 'string' && !(body instanceof ArrayBuffer) && !(body instanceof Uint8Array) && !(body instanceof Blob) && !(body instanceof FormData) && !(body instanceof URLSearchParams)) {
      // ReadableStream / Request body cannot be replayed safely on 307/308.
      throw new Error('Cannot follow redirect with streamed request body')
    }
  }
}
