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

function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
}

/**
 * Check if a hostname (possibly bracketed IPv6 like "[::1]") is a private/reserved address.
 * Handles IPv4 private/reserved ranges, IPv6 loopback/unique-local/link-local,
 * IPv4-mapped, IPv4-compatible, NAT64 and 6to4 embedded IPv4 addresses.
 */
function isPrivateHost(hostname: string): boolean {
  return isPrivateIPLiteral(stripIpv6Brackets(hostname))
}

/** Check if an IP address string is private/reserved. Exported for tests. */
export function isPrivateIp(ip: string): boolean {
  return isPrivateIPLiteral(stripIpv6Brackets(ip))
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
  const h = stripIpv6Brackets(hostname)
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

function effectiveAllowPrivate(opts?: { allowPrivate?: boolean }): boolean {
  return opts?.allowPrivate === true || Deno.env.get('PROXY_BLOCK_PRIVATE') === '0'
}

/**
 * Validate hostname policies (literal IP ranges, metadata, allow/block lists,
 * IP-echo list) and resolve DNS. Returns the validated IP addresses that a
 * connection MUST be pinned to. All returned addresses are safe to connect to
 * at the moment of resolution.
 */
export async function assertSafeHost(hostname: string, opts?: { allowPrivate?: boolean }): Promise<string[]> {
  const allowPrivate = effectiveAllowPrivate(opts)
  const host = hostname.toLowerCase()
  const bareHost = stripIpv6Brackets(host)

  if (!allowPrivate && isPrivateHost(host)) {
    throw new Error(`blocked private: ${hostname}`)
  }
  if (METADATA_HOSTS.includes(bareHost)) {
    throw new Error('blocked metadata')
  }
  const allow = Deno.env
    .get('PROXY_ALLOW_DOMAINS')
    ?.split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean)
  if (allow?.length) {
    const ok = allow.some(d => (d.startsWith('*.') ? host.endsWith(d.slice(1)) : host === d))
    if (!ok) throw new Error(`blocked allowlist: ${hostname}`)
  }
  const block =
    Deno.env
      .get('PROXY_BLOCK_DOMAINS')
      ?.split(',')
      .map(s => s.trim().toLowerCase())
      .filter(Boolean) ?? []
  if (block.some(d => (d.startsWith('*.') ? host.endsWith(d.slice(1)) : host === d))) {
    throw new Error(`blocked domain: ${hostname}`)
  }

  // Built-in IP-echo blocklist (see IP_ECHO_BLOCKLIST) — applies to every
  // assertSafeUrl caller so variant paths like /api/webp/ are covered too.
  if (Deno.env.get('PROXY_ALLOW_IP_ECHO') != '1' && isIpEchoHost(host)) {
    throw new Error(`blocked ip-echo domain: ${hostname}`)
  }

  if (isLiteralIp(bareHost)) {
    return [bareHost]
  }

  // DNS resolution check for non-literal-IP hostnames (nip.io bypass prevention)
  const resolvedIps = await resolveAndCheck(bareHost)
  for (const ip of resolvedIps) {
    if (METADATA_HOSTS.includes(ip)) {
      throw new Error(`blocked metadata: ${ip} (via ${hostname})`)
    }
    if (!allowPrivate && isPrivateIp(ip)) {
      throw new Error(`blocked resolved private: ${ip} (via ${hostname})`)
    }
  }
  return resolvedIps
}

export async function assertSafeUrl(input: string, opts?: { allowPrivate?: boolean }): Promise<URL> {
  const u = new URL(input)
  if (!['http:', 'https:'].includes(u.protocol)) {
    throw new Error(`blocked protocol: ${u.protocol}`)
  }
  await assertSafeHost(u.hostname, opts)
  return u
}

const REDIRECT_STATUSES = [301, 302, 303, 307, 308]

// ---------------------------------------------------------------------------
// Pinned egress proxy
// ---------------------------------------------------------------------------
//
// `assertSafeUrl` resolves DNS, but a plain `fetch()` performs its own DNS
// lookup afterwards — an attacker-controlled DNS server can answer with a
// public IP during validation and a private IP (127.0.0.1, 169.254.169.254…)
// when the socket is actually opened (DNS rebinding / TOCTOU).
//
// Deno's fetch client has no resolver callback, so we run a tiny local HTTP
// proxy that resolves DNS itself, validates the addresses, and connects to the
// exact IP it validated. fetch() is pointed at that proxy through
// `Deno.createHttpClient`, keeping TLS/SNI/certificate checks end-to-end on the
// original hostname while eliminating the rebinding window. One local proxy
// (and client) is lazily created per policy (strict / allowPrivate).

const EGRESS_MAX_HEADER_BYTES = 64 * 1024
const EGRESS_HEADER_TIMEOUT_MS = 10_000
const EGRESS_CONNECT_TIMEOUT_MS = 10_000

interface EgressProxyState {
  port: number
  client: Deno.HttpClient
}

const egressProxies = new Map<boolean, EgressProxyState>()

function byteIndexOfHeaderEnd(buf: Uint8Array): number {
  for (let i = 0; i + 3 < buf.length; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) return i
  }
  return -1
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  if (a.length === 0) return new Uint8Array(b)
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

function startUnrefTimer(ms: number, cb: () => void): ReturnType<typeof setTimeout> {
  const timer = setTimeout(cb, ms)
  Deno.unrefTimer(timer)
  return timer
}

async function readEgressHead(conn: Deno.Conn): Promise<{ head: string; rest: Uint8Array }> {
  let buf = new Uint8Array(0)
  const tmp = new Uint8Array(8192)
  const deadline = Date.now() + EGRESS_HEADER_TIMEOUT_MS
  while (true) {
    const end = byteIndexOfHeaderEnd(buf)
    if (end !== -1) {
      return {
        head: new TextDecoder().decode(buf.subarray(0, end)),
        rest: buf.subarray(end + 4),
      }
    }
    if (buf.length > EGRESS_MAX_HEADER_BYTES) throw new Error('egress header too large')
    const remaining = deadline - Date.now()
    if (remaining <= 0) throw new Error('egress header timeout')
    let timer: ReturnType<typeof setTimeout> | undefined
    const n = await new Promise<number | null>((resolve, reject) => {
      timer = startUnrefTimer(remaining, () => resolve(null))
      conn.read(tmp).then(resolve, reject)
    })
    if (timer !== undefined) clearTimeout(timer)
    if (n === null) throw new Error('egress header timeout')
    if (n <= 0) throw new Error('egress connection closed')
    buf = concatBytes(buf, tmp.slice(0, n))
  }
}

export function parseConnectAuthority(authority: string): { hostname: string; port: number } {
  let host: string
  let portText: string
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']')
    if (close === -1 || authority[close + 1] !== ':') throw new Error('invalid CONNECT authority')
    host = authority.slice(1, close)
    portText = authority.slice(close + 2)
  } else {
    const colon = authority.lastIndexOf(':')
    if (colon <= 0) throw new Error('invalid CONNECT authority')
    host = authority.slice(0, colon)
    portText = authority.slice(colon + 1)
  }
  const port = Number(portText)
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('invalid CONNECT authority')
  }
  return { hostname: host, port }
}

async function connectValidatedIp(ip: string, port: number): Promise<Deno.Conn> {
  let settled = false
  const attempt = Deno.connect({ hostname: ip, port }).then(conn => {
    if (settled) {
      try {
        conn.close()
      } catch {
        // already closed
      }
    }
    return conn
  })
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const conn = await Promise.race([
      attempt,
      new Promise<never>((_, reject) => {
        timer = startUnrefTimer(EGRESS_CONNECT_TIMEOUT_MS, () =>
          reject(new Error('egress connect timeout'))
        )
      }),
    ])
    settled = true
    return conn
  } catch (err) {
    settled = true
    throw err
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

async function connectAnyValidatedIp(ips: string[], port: number): Promise<Deno.Conn> {
  let lastError: unknown
  for (const ip of ips) {
    try {
      return await connectValidatedIp(ip, port)
    } catch (err) {
      lastError = err
    }
  }
  throw lastError instanceof Error ? lastError : new Error('egress connect failed')
}

async function sendEgressError(conn: Deno.Conn, status: number, reason: string): Promise<void> {
  try {
    await conn.write(
      new TextEncoder().encode(`HTTP/1.1 ${status} ${reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`)
    )
  } catch {
    // client already gone
  }
}

async function relayConn(src: Deno.Conn, dst: Deno.Conn): Promise<void> {
  try {
    await src.readable.pipeTo(dst.writable, { preventClose: true })
  } catch {
    // closed / reset by either side
  }
  try {
    await dst.closeWrite()
  } catch {
    // already closed
  }
}

async function handleEgressConnection(conn: Deno.Conn, allowPrivate: boolean): Promise<void> {
  let upstream: Deno.Conn | null = null
  try {
    const { head, rest } = await readEgressHead(conn)
    const lines = head.split('\r\n')
    const [method, target] = lines[0].split(' ')
    if (!method || !target) {
      await sendEgressError(conn, 400, 'Bad Request')
      return
    }

    if (method === 'CONNECT') {
      const { hostname, port } = parseConnectAuthority(target)
      const ips = await assertSafeHost(hostname, { allowPrivate })
      upstream = await connectAnyValidatedIp(ips, port)
      await conn.write(new TextEncoder().encode('HTTP/1.1 200 Connection Established\r\n\r\n'))
      if (rest.length) await upstream.write(rest)
    } else {
      if (!/^https?:\/\//i.test(target)) {
        await sendEgressError(conn, 400, 'Bad Request')
        return
      }
      const url = new URL(target)
      if (url.protocol !== 'http:') {
        await sendEgressError(conn, 400, 'Bad Request')
        return
      }
      const ips = await assertSafeHost(url.hostname, { allowPrivate })
      const port = url.port ? Number(url.port) : 80
      upstream = await connectAnyValidatedIp(ips, port)

      const forwarded: string[] = [`${method} ${url.pathname || '/'}${url.search} HTTP/1.1`]
      for (const line of lines.slice(1)) {
        const lower = line.toLowerCase()
        if (lower.startsWith('proxy-connection:') || lower.startsWith('connection:') || line === '') continue
        forwarded.push(line)
      }
      forwarded.push('Connection: close')
      const payload = new TextEncoder().encode(forwarded.join('\r\n') + '\r\n\r\n')
      await upstream.write(payload)
      if (rest.length) await upstream.write(rest)
    }

    const up = upstream
    await Promise.allSettled([relayConn(conn, up), relayConn(up, conn)])
  } catch (err) {
    const msg = err instanceof Error ? err.message : ''
    await sendEgressError(conn, msg.startsWith('blocked') ? 403 : 502, msg.startsWith('blocked') ? 'Forbidden' : 'Bad Gateway')
  } finally {
    try {
      upstream?.close()
    } catch {
      // already closed
    }
    try {
      conn.close()
    } catch {
      // already closed
    }
  }
}

function startEgressProxy(allowPrivate: boolean): EgressProxyState {
  const listener = Deno.listen({ hostname: '127.0.0.1', port: 0 })
  listener.unref()
  const port = (listener.addr as Deno.NetAddr).port
  ;(async () => {
    for await (const conn of listener) {
      handleEgressConnection(conn, allowPrivate).catch(() => {
        try {
          conn.close()
        } catch {
          // already closed
        }
      })
    }
  })().catch(() => {
    // listener closed
  })
  const client = Deno.createHttpClient({
    proxy: { transport: 'http', url: `http://127.0.0.1:${port}` },
    poolMaxIdlePerHost: 4,
  })
  return { port, client }
}

/**
 * Return the shared Deno HTTP client whose connections are pinned to a
 * validated DNS resolution (see pinned egress proxy above).
 */
export function getPinnedHttpClient(allowPrivate = false): Deno.HttpClient {
  const policy = allowPrivate || Deno.env.get('PROXY_BLOCK_PRIVATE') === '0'
  let state = egressProxies.get(policy)
  if (!state) {
    state = startEgressProxy(policy)
    egressProxies.set(policy, state)
  }
  return state.client
}

/**
 * Fetch a user-supplied URL safely:
 * - validates the initial URL and every redirect hop with `assertSafeUrl`
 * - pins every connection to the validated DNS resolution via the local
 *   egress proxy (closes the DNS rebinding TOCTOU window)
 * - uses `redirect: 'manual'` so the runtime never follows a redirect on its own
 *   (prevents 302 → 127.0.0.1 / metadata IP SSRF bypasses)
 */
export async function safeFetch(
  input: string | URL,
  init: RequestInit = {},
  opts: { allowPrivate?: boolean; maxRedirects?: number } = {}
): Promise<Response> {
  const allowPrivate = effectiveAllowPrivate(opts)
  let current = await assertSafeUrl(input instanceof URL ? input.href : input, { allowPrivate })
  let method = (init.method ?? 'GET').toUpperCase()
  let body: BodyInit | null | undefined = init.body
  const headers = new Headers(init.headers)
  const maxRedirects = opts.maxRedirects ?? 5
  const client = getPinnedHttpClient(allowPrivate)

  for (let redirects = 0; ; redirects++) {
    const res = await fetch(current, {
      ...init,
      method,
      body,
      headers,
      redirect: 'manual',
      client,
    } as RequestInit & { client: Deno.HttpClient })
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
    } else if (
      body != null &&
      typeof body !== 'string' &&
      !(body instanceof ArrayBuffer) &&
      !(body instanceof Uint8Array) &&
      !(body instanceof Blob) &&
      !(body instanceof FormData) &&
      !(body instanceof URLSearchParams)
    ) {
      // ReadableStream / Request body cannot be replayed safely on 307/308.
      throw new Error('Cannot follow redirect with streamed request body')
    }
  }
}
