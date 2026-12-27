import { join } from '@std/path'

/** Path of the X Media cookies JSON file (X_MEDIA_COOKIES_FILE or default cookies.json). */
export function getXMediaCookiesPath(): string {
  return Deno.env.get('X_MEDIA_COOKIES_FILE') ?? join(import.meta.dirname!, 'cookies.json')
}

/** Whether server-side X Media credentials are available (JSON env var or cookies file). */
export function hasXMediaServerCookies(): boolean {
  if (Deno.env.get('X_MEDIA_COOKIES')?.trim()) return true
  try {
    return Deno.statSync(getXMediaCookiesPath()).isFile
  } catch {
    return false
  }
}
