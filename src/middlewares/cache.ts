import type { Context, MiddlewareHandler } from 'hono'
import type { StatusCode } from 'hono/utils/http-status'
import { sanitizeUrl } from '@lib/sanitize.ts'

/**
 * status codes that can be cached by default.
 */
const defaultCacheableStatusCodes: ReadonlyArray<StatusCode> = [200]
const shouldSkipCache = (res: Response) => {
  // Don't cache for Vary: *
  // https://www.rfc-editor.org/rfc/rfc9111#section-4.1
  // Also note that some runtimes throw a TypeError for it.
  const vary = res.headers.get('Vary')
  if (vary && vary.includes('*')) {
    return true
  }

  const cacheControl = res.headers.get('Cache-Control')
  if (cacheControl && /(?:^|,\s*)(?:private|no-(?:store|cache))(?:\s*(?:=|,|$))/i.test(cacheControl)) {
    return true
  }

  if (res.headers.has('Set-Cookie')) {
    return true
  }

  return false
}

/**
 * Cache metadata for tracking expiration and access times
 */
interface CacheMetadata {
  createdAt: number
  lastAccessedAt: number
  expiresAt: number | null
  key: string
  size?: number
}

/**
 * Parse max-age from Cache-Control header
 */
const parseMaxAge = (cacheControl: string | undefined): number | null => {
  if (!cacheControl) return null
  const match = cacheControl.match(/max-age=(\d+)/i)
  return match ? parseInt(match[1], 10) * 1000 : null
}

/**
 * Get metadata cache key for a given cache key
 */
const getMetadataKey = (key: string): string => {
  return `${key}&__metadata__`
}

const LEGACY_CACHE_KEYS_KEY = 'http://__metadata__.cache.keys'
const SENSITIVE_URL_PARAM_RE =
  /[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|PHPSESSID|ct0|key|secret|password)=/i
const METADATA_HIT_WRITE_INTERVAL = 30_000
/**
 * List metadata entry keys directly from CacheStorage. This avoids keeping a
 * separate index entry that had to be rewritten (O(n)) on every store/delete.
 */
const listMetadataKeys = async (metadataCache: Cache): Promise<string[]> => {
  const requests = await metadataCache.keys()
  const keys: string[] = []
  for (const request of requests) {
    if (request.url === LEGACY_CACHE_KEYS_KEY) continue
    keys.push(request.url)
  }
  return keys
}

/**
 * Clean expired entries from cache
 */
const cleanExpiredEntries = async (cache: Cache, metadataCache: Cache, now: number = Date.now()): Promise<void> => {
  console.log('[cache-middleware]: clean expired entries')
  try {
    const metadataKeys = await listMetadataKeys(metadataCache)
    const expired: Array<{ key: string; metadataKey: string }> = []
    for (const metadataKey of metadataKeys) {
      const metadataResponse = await metadataCache.match(metadataKey)
      if (!metadataResponse) continue
      const metadata = (await metadataResponse.json()) as CacheMetadata

      // Check if expired
      if (metadata.expiresAt && metadata.expiresAt < now) {
        expired.push({ key: metadata.key, metadataKey })
      }
    }
    // Delete expired entries from both caches
    await Promise.all(
      expired.map(async ({ key, metadataKey }) => {
        await cache.delete(key)
        await metadataCache.delete(metadataKey)
      })
    )
  } catch (error) {
    console.error('Error cleaning expired cache entries:', error)
  }
}

/**
 * Enforce cache size limit by removing least recently used entries
 */
const enforceCacheSizeLimit = async (
  cache: Cache,
  metadataCache: Cache,
  maxSizeBytes: number | undefined,
  maxEntries: number | undefined
): Promise<void> => {
  if (!maxSizeBytes && !maxEntries) return
  console.log('[cache-middleware]: enforce cache size limit (LRU)')
  try {
    const metadataKeys = await listMetadataKeys(metadataCache)
    if (metadataKeys.length === 0) return
    // Collect metadata using stored sizes (no response body reads needed)
    const entries: Array<{ metadata: CacheMetadata; metadataKey: string; size: number }> = []
    for (const metadataKey of metadataKeys) {
      const metadataResponse = await metadataCache.match(metadataKey)
      if (!metadataResponse) continue
      const metadata = (await metadataResponse.json()) as CacheMetadata
      entries.push({ metadata, metadataKey, size: metadata.size ?? 0 })
    }
    // Sort by lastAccessedAt (oldest first - LRU)
    entries.sort((a, b) => a.metadata.lastAccessedAt - b.metadata.lastAccessedAt)
    // Determine entries to delete based on both maxEntries and maxSizeBytes
    let totalSize = entries.reduce((sum, entry) => sum + entry.size, 0)
    const entriesToDelete: Array<{ metadataKey: string; key: string; size: number }> = []
    for (const entry of entries) {
      const exceedsEntries = maxEntries !== undefined && entries.length - entriesToDelete.length > maxEntries
      const exceedsSize = maxSizeBytes !== undefined && totalSize > maxSizeBytes
      if (!exceedsEntries && !exceedsSize) break
      totalSize -= entry.size
      entriesToDelete.push({ metadataKey: entry.metadataKey, key: entry.metadata.key, size: entry.size })
    }
    // Batch delete all excess entries at once
    await Promise.all(
      entriesToDelete.map(async ({ key, metadataKey }) => {
        await cache.delete(key)
        await metadataCache.delete(metadataKey)
      })
    )
  } catch (error) {
    console.error('Error enforcing cache size limit:', error)
  }
}

/**
 * Background task to periodically clean the cache
 */
const startBackgroundCleanup = (
  cacheName: string,
  options: {
    maxAge?: number
    maxSizeBytes?: number
    maxEntries?: number
    cleanupInterval?: number
  }
): (() => void) => {
  const { maxAge, maxSizeBytes, maxEntries, cleanupInterval = 5 * 60 * 1000 } = options
  if (!maxAge && !maxSizeBytes && !maxEntries) {
    return () => {} // No cleanup needed
  }
  const timerId = setInterval(async () => {
    try {
      const cache = await caches.open(cacheName)
      const metadataCache = await caches.open(`${cacheName}:metadata`)
      if (maxAge) {
        await cleanExpiredEntries(cache, metadataCache)
      }
      if (maxSizeBytes || maxEntries) {
        await enforceCacheSizeLimit(cache, metadataCache, maxSizeBytes, maxEntries)
      }
    } catch (error) {
      console.error('Error in background cleanup:', error)
    }
  }, cleanupInterval)
  if (typeof Deno.unrefTimer === 'function') Deno.unrefTimer(timerId)
  // Return cleanup function
  return () => clearInterval(timerId)
}

/**
 * Cache Middleware for Hono.
 *
 * @see {@link https://hono.dev/docs/middleware/builtin/cache}
 *
 * @param {Object} options - The options for the cache middleware.
 * @param {string | Function} options.cacheName - The name of the cache. Can be used to store multiple caches with different identifiers.
 * @param {string} [options.cacheControl] - A string of directives for the `Cache-Control` header.
 * @param {string | string[]} [options.vary] - Sets the `Vary` header in the response. If the original response header already contains a `Vary` header, the values are merged, removing any duplicates.
 * @param {Function} [options.keyGenerator] - Generates keys for every request in the `cacheName` store. This can be used to cache data based on request parameters or context parameters.
 * @param {number[]} [options.cacheableStatusCodes=[200]] - An array of status codes that can be cached.
 * @param {number} [options.maxAge] - Maximum age of cache entries in milliseconds. If not specified, uses max-age from Cache-Control header or never expires.
 * @param {number} [options.maxSizeBytes] - Maximum size of cache in bytes. Uses LRU eviction when limit is exceeded.
 * @param {number} [options.cleanupInterval=300000] - Interval in milliseconds for background cleanup. Default is 5 minutes.
 * @param {Function} [options.shouldBypassCache] - Function to determine if cache should be bypassed for a specific request. Receives context as parameter.
 * @returns {MiddlewareHandler} The middleware handler function.
 * @throws {Error} If the `vary` option includes "*".
 *
 * @example
 * ```ts
 * app.get(
 *   '*',
 *   cache({
 *     cacheName: 'my-app',
 *     cacheControl: 'max-age=3600',
 *     maxAge: 3600000, // 1 hour
 *     maxSizeBytes: 50 * 1024 * 1024, // 50MB
 *     cleanupInterval: 600000, // 10 minutes
 *   })
 * )
 * ```
 *
 * @example
 * Force update a specific route:
 * ```ts
 * app.get(
 *   '/api/data',
 *   cache({
 *     cacheName: 'api-cache',
 *     cacheControl: 'max-age=3600',
 *   }),
 *   async (c) => {
 *     // Force update if ?refresh=true is present
 *     const bypassCache = c.req.query('refresh') === 'true'
 *     c.set('bypassCache', bypassCache)
 *
 *     return fetchData()
 *   }
 * )
 * ```
 */
export const cache = (options: {
  cacheName: string | ((c: Context) => Promise<string> | string)
  cacheControl?: string
  vary?: string | string[]
  keyGenerator?: (c: Context) => Promise<string> | string
  cacheableStatusCodes?: StatusCode[]
  maxAge?: number
  maxSizeBytes?: number
  maxEntries?: number
  cleanupInterval?: number
  shouldBypassCache?: (c: Context) => boolean | Promise<boolean>
}): MiddlewareHandler => {
  if (!globalThis.caches) {
    console.log('Cache Middleware is not enabled because caches is not defined.')
    return async (_c, next) => await next()
  }

  const { maxAge, maxSizeBytes, maxEntries, cleanupInterval = 5 * 60 * 1000 } = options

  const cacheControlDirectives = options.cacheControl?.split(',').map(directive => directive.toLowerCase())
  const varyDirectives = Array.isArray(options.vary)
    ? options.vary
    : options.vary?.split(',').map(directive => directive.trim())
  // RFC 7231 Section 7.1.4 specifies that "*" is not allowed in Vary header.
  if (options.vary?.includes('*')) {
    throw new Error('Middleware vary configuration cannot include "*", as it disallows effective caching.')
  }

  const cacheableStatusCodes = new Set<number>(options.cacheableStatusCodes ?? defaultCacheableStatusCodes)

  const addHeader = (c: Context) => {
    if (cacheControlDirectives) {
      const existingDirectives =
        c.res.headers
          .get('Cache-Control')
          ?.split(',')
          .map(d => d.trim().split('=', 1)[0]) ?? []

      for (const directive of cacheControlDirectives) {
        let [name, value] = directive.trim().split('=', 2)
        name = name.toLowerCase()
        if (!existingDirectives.includes(name)) {
          c.header('Cache-Control', `${name}${value ? `=${value}` : ''}`, { append: true })
        }
      }
    }

    if (varyDirectives) {
      const existingDirectives =
        c.res.headers
          .get('Vary')
          ?.split(',')
          .map(d => d.trim()) ?? []
      const vary = Array.from(
        new Set([...existingDirectives, ...varyDirectives].map(directive => directive.toLowerCase()))
      ).sort()
      if (vary.includes('*')) {
        c.header('Vary', '*')
      } else {
        c.header('Vary', vary.join(', '))
      }
    }
  }

  // Map to track cleanup timers for dynamic cache names
  const cleanupTimers = new Map<string, () => void>()

  return async function cache(c, next) {
    let key = c.req.url
    if (options.keyGenerator) {
      key = await options.keyGenerator(c)
    }
    // Sanitize sensitive query params and mask auth header presence
    key = sanitizeUrl(key)
    const hasAuth = Boolean(
      c.req.header('authorization') || c.req.header('x-auth') || c.req.header('cookie')?.includes('PHPSESSID')
    )
    key = `${key}${key.includes('?') ? '&' : '?'}auth=${hasAuth ? '1' : '0'}`

    const cacheName = typeof options.cacheName === 'function' ? await options.cacheName(c) : options.cacheName
    const cache = await caches.open(cacheName)
    const metadataCache = await caches.open(`${cacheName}:metadata`)
    const metadataKey = getMetadataKey(key)

    // Start cleanup timer for this cache name if not already started
    if ((maxAge || maxSizeBytes || maxEntries) && !cleanupTimers.has(cacheName)) {
      const stopTimer = startBackgroundCleanup(cacheName, {
        maxAge,
        maxSizeBytes,
        maxEntries,
        cleanupInterval,
      })
      cleanupTimers.set(cacheName, stopTimer)
    }

    // Check if cache should be bypassed
    let shouldBypass = false
    if (options.shouldBypassCache) {
      shouldBypass = await options.shouldBypassCache(c)
    } else {
      shouldBypass = Boolean(
        c.req.header('authorization') || c.req.header('x-auth') || c.req.header('cookie')?.includes('PHPSESSID')
      )
    }
    // I1: Bypass cache if URL contains sensitive query parameter names
    if (!shouldBypass) {
      shouldBypass = SENSITIVE_URL_PARAM_RE.test(c.req.url)
    }

    const now = Date.now()
    const response = await cache.match(key)
    let cachedMetadata: CacheMetadata | null = null
    if (response) {
      // Get metadata
      const metadataResponse = await metadataCache.match(metadataKey)
      if (metadataResponse) {
        cachedMetadata = (await metadataResponse.json()) as CacheMetadata
      }

      // Check if cache is expired
      let isExpired = false
      if (cachedMetadata?.expiresAt && cachedMetadata.expiresAt < now) {
        isExpired = true
      }

      // Return cached response if not expired or not forcing update
      if (!isExpired && !shouldBypass) {
        c.header('X-Cache', 'HIT')

        // Update metadata access time (throttled to avoid a write per hit)
        if (cachedMetadata && now - cachedMetadata.lastAccessedAt > METADATA_HIT_WRITE_INTERVAL) {
          cachedMetadata.lastAccessedAt = now
          await metadataCache.put(
            metadataKey,
            new Response(JSON.stringify(cachedMetadata), {
              headers: { 'Content-Type': 'application/json' },
            })
          )
        }
        const hitHeaders = new Headers(response.headers)
        hitHeaders.set('X-Cache', 'HIT')
        return new Response(response.body, {
          status: response.status,
          statusText: response.statusText,
          headers: hitHeaders,
        })
      }

      // Delete expired or bypassed entry
      if (isExpired || shouldBypass) {
        await cache.delete(key)
        await metadataCache.delete(metadataKey)
      }
    }

    // Fetch fresh response
    await next()

    if (!cacheableStatusCodes.has(c.res.status) || c.res.headers.get('Cache-Control')?.includes('no-store')) {
      c.header('X-Cache', 'BYPASS')
      return
    }

    // Authenticated / credential-bearing responses must never enter the shared cache.
    if (shouldBypass) {
      c.header('X-Cache', 'BYPASS')
      return
    }

    addHeader(c)

    if (shouldSkipCache(c.res) || c.get('bypassCache') === true) {
      c.header('X-Cache', 'BYPASS')
      return
    }

    c.header('X-Cache', response ? 'EXPIRED' : 'MISS')

    const res = c.res.clone()
    const declaredSize = Number(c.res.headers.get('content-length') || 0)
    let size = Number.isFinite(declaredSize) && declaredSize > 0 ? declaredSize : 0
    if (!size) {
      try {
        size = (await res.clone().arrayBuffer()).byteLength
      } catch {
        size = 0
      }
    }

    // Calculate expiration
    let expiresAt: number | null = null
    const headerMaxAge = parseMaxAge(c.res.headers.get('Cache-Control') || undefined)
    if (headerMaxAge) {
      expiresAt = now + headerMaxAge
    } else if (maxAge) {
      expiresAt = now + maxAge
    }

    // Enforce size and entry limits before storing
    if (maxSizeBytes || maxEntries) {
      await enforceCacheSizeLimit(cache, metadataCache, maxSizeBytes, maxEntries)
    }

    // Store metadata (size is recorded so LRU never has to read response bodies)
    const metadata: CacheMetadata = {
      createdAt: now,
      lastAccessedAt: now,
      expiresAt,
      key,
      size,
    }

    await cache.put(key, res)
    await metadataCache.put(
      metadataKey,
      new Response(JSON.stringify(metadata), {
        headers: { 'Content-Type': 'application/json' },
      })
    )
  }
}

/**
 * Manually clear all cache entries for a specific cache name
 */
export const clearCache = async (cacheName: string): Promise<void> => {
  console.log(`[cache-middleware]: clear cache "${cacheName}" `)
  try {
    await caches.delete(cacheName)
    await caches.delete(`${cacheName}:metadata`)
  } catch (error) {
    console.error(`Error clearing cache ${cacheName}:`, error)
    throw error
  }
}

/**
 * Manually delete a specific cache entry
 */
export const deleteCacheEntry = async (cacheName: string, key: string): Promise<boolean> => {
  console.log(`[cache-middleware]: delete cache entry "${key}" of "${cacheName}" `)
  try {
    const cache = await caches.open(cacheName)
    const metadataCache = await caches.open(`${cacheName}:metadata`)

    const metadataKey = getMetadataKey(key)
    const [deletedFromCache, deletedFromMetadata] = await Promise.all([
      cache.delete(key),
      metadataCache.delete(metadataKey),
    ])

    return deletedFromCache || deletedFromMetadata
  } catch (error) {
    console.error(`Error deleting cache entry ${key}:`, error)
    return false
  }
}

/**
 * Get cache statistics
 */
export const getCacheStats = async (
  cacheName: string
): Promise<{
  count: number
  totalSize: number
  expiredCount: number
  entries: Array<{ key: string; createdAt: number; lastAccessedAt: number; expiresAt: number | null; size: number }>
}> => {
  try {
    const cache = await caches.open(cacheName)
    const metadataCache = await caches.open(`${cacheName}:metadata`)
    const entries: Array<{
      key: string
      createdAt: number
      lastAccessedAt: number
      expiresAt: number | null
      size: number
    }> = []
    const metadataKeys = await listMetadataKeys(metadataCache)
    const now = Date.now()
    let expiredCount = 0
    let totalSize = 0
    for (const metadataKey of metadataKeys) {
      const metadataResponse = await metadataCache.match(metadataKey)
      if (!metadataResponse) continue
      const metadata = (await metadataResponse.json()) as CacheMetadata
      const size = metadata.size ?? 0
      totalSize += size
      if (metadata.expiresAt && metadata.expiresAt < now) {
        expiredCount++
      }
      entries.push({
        key: metadata.key,
        createdAt: metadata.createdAt,
        lastAccessedAt: metadata.lastAccessedAt,
        expiresAt: metadata.expiresAt,
        size,
      })
    }
    return {
      count: entries.length,
      totalSize,
      expiredCount,
      entries: entries.sort((a, b) => b.lastAccessedAt - a.lastAccessedAt),
    }
  } catch (error) {
    console.error(`Error getting cache stats for ${cacheName}:`, error)
    throw error
  }
}

/**
 * Force revalidation of a specific cache entry
 */
export const revalidateCacheEntry = async (
  cacheName: string,
  key: string,
  fetchFn: () => Promise<Response>
): Promise<Response> => {
  console.log(`[cache-middleware]: revalidate cache entry "${key}" of "${cacheName}" `)
  try {
    const response = await fetchFn()

    if (!response.ok) {
      throw new Error(`Fetch failed with status ${response.status}`)
    }
    const cache = await caches.open(cacheName)
    const metadataCache = await caches.open(`${cacheName}:metadata`)

    const now = Date.now()
    // Calculate expiration
    let expiresAt: number | null = null
    const headerMaxAge = parseMaxAge(response.headers.get('Cache-Control') || undefined)
    if (headerMaxAge) {
      expiresAt = now + headerMaxAge
    }
    // Store response and metadata
    await cache.put(key, response.clone())

    const metadata: CacheMetadata = {
      createdAt: now,
      lastAccessedAt: now,
      expiresAt,
      key,
    }

    await metadataCache.put(
      getMetadataKey(key),
      new Response(JSON.stringify(metadata), {
        headers: { 'Content-Type': 'application/json' },
      })
    )
    return response
  } catch (error) {
    console.error(`Error revalidating cache entry ${key}:`, error)
    throw error
  }
}
