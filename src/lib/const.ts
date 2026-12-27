const getCommaSplitVals = (str?: string) => {
  return (
    str
      ?.trim()
      ?.split(',')
      ?.map(s => s.trim())
      ?.filter(Boolean) || []
  )
}

export const GET_API_TOKEN = () => Deno.env.get('API_TOKEN')?.trim()
export const GET_ACCEPT_DOMAINS = () => getCommaSplitVals(Deno.env.get('ACCEPT_DOMAINS'))
export const UA_BLACKLIST = getCommaSplitVals(Deno.env.get('UA_BLACKLIST'))
export const MAX_DOWNLOAD_BYTES = Number(Deno.env.get('MAX_DOWNLOAD_BYTES') ?? 52428800) || 52428800

export const PIXIV_COOKIE = Deno.env.get('PIXIV_COOKIE')?.trim()
export const PIXIV_ACCOUNT_TOKEN = Deno.env.get('PIXIV_ACCOUNT_TOKEN')?.trim()
export const PIXIV_ACCOUNT_TOKEN_ALTS = getCommaSplitVals(Deno.env.get('PIXIV_ACCOUNT_TOKEN_ALTS'))
export const SAUCENAO_API_KEY = Deno.env.get('SAUCENAO_API_KEY')?.trim()

/** 动态读取凭证，便于运行期/测试更新环境变量 */
export const getPixivAccountToken = () => Deno.env.get('PIXIV_ACCOUNT_TOKEN')?.trim() ?? PIXIV_ACCOUNT_TOKEN
export const getPixivAccountTokenAlts = () => {
  const envAlts = getCommaSplitVals(Deno.env.get('PIXIV_ACCOUNT_TOKEN_ALTS'))
  return envAlts.length ? envAlts : PIXIV_ACCOUNT_TOKEN_ALTS
}
export const getSaucenaoApiKey = () => Deno.env.get('SAUCENAO_API_KEY')?.trim() ?? SAUCENAO_API_KEY

export const PIXIV_API_HEADERS = {
  'App-OS': 'Android',
  'App-OS-Version': 'Android 16.0',
  'App-Version': '6.194.0',
  'Accept-Language': 'zh-CN',
  'User-Agent': 'PixivAndroidApp/6.194.0 (Android 16.0; Pixel 9)',
}

export const UA_HEADER = {
  'user-agent':
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36',
}

export const HIBIAPI_BASE = Deno.env.get('HIBIAPI_BASE')?.trim()
export const SILICONClOUD_APT_KEY = Deno.env.get('SILICONClOUD_APT_KEY')?.trim()

/** Gelbooru API credentials (must be supplied via env; never hardcode). */
export const getGelbooruCredentials = (): { apiKey: string; userId: string } | null => {
  const apiKey = Deno.env.get('GELBOORU_API_KEY')?.trim()
  const userId = Deno.env.get('GELBOORU_USER_ID')?.trim()
  return apiKey && userId ? { apiKey, userId } : null
}

/** Youdao web-translate signing/encryption keys (must be supplied via env; never hardcode). */
export const getYoudaoCredentials = (): { secretKey: string; aesKey: string; aesIv: string } | null => {
  const secretKey = Deno.env.get('YOUDAO_SECRET_KEY')?.trim()
  const aesKey = Deno.env.get('YOUDAO_AES_KEY')?.trim()
  const aesIv = Deno.env.get('YOUDAO_AES_IV')?.trim()
  return secretKey && aesKey && aesIv ? { secretKey, aesKey, aesIv } : null
}
