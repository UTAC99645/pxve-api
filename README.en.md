# Pxve API

[![Version](https://img.shields.io/badge/Version-1.9.2-blue.svg)](https://github.com/asadahimeka/pxve-api)
[![Deno](https://img.shields.io/badge/Deno-2-blue.svg)](https://deno.land/)
[![Hono](https://img.shields.io/badge/Hono-E36002.svg?style=flat&logo=Hono&logoColor=white)](https://hono.dev/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ask DeepWiki](https://img.shields.io/badge/Ask_DeepWiki-_.svg?style=flat&color=0678b9)](https://deepwiki.com/asadahimeka/pxve-api)
[![zread](https://img.shields.io/badge/Ask_Zread-_.svg?style=flat&color=00b0aa)](https://zread.ai/asadahimeka/pxve-api)

English | [中文](./README.md)

A program that implements an easy-to-use API for Pixiv-related sites, used by [Pixiv Viewer](https://github.com/asadahimeka/pixiv-viewer).

## 🟢 Node.js Version

This branch (`main`) is the Deno edition. A `nodejs` branch provides a Node.js (v24 + pnpm) implementation with the same API; only runtime-level details differ: dependencies via `package.json`/`pnpm-lock.yaml`, import alias `#lib/*`, and tests via `npm test` (node:test). Switch branches as needed.

## ✨ Features

- 🎨 **Pixiv API** - Supports Pixiv App API and Web API
- 🔌 **HibiAPI Compatibility** - Pixiv endpoints are compatible with the [HibiAPI](https://github.com/mixmoe/HibiAPI) format
- 🎬 **Animated Image Processing** - Ugoira animation conversion
- 📚 **Novel Translation** - Pixiv novel translation support
- 🖼️ **Image Processing** - WebP conversion, image proxy
- 🔍 **Image Search** - Integrated SauceNAO API
- 🔐 **Security Protection** - Rate limiting, domain whitelist, UA blacklist
- 📖 **API Documentation** - Integrated Swagger UI and Scalar documentation
- 🐳 **Docker Support** - Docker deployment provided

## 🚀 Quick Start

### Requirements

Deno 2.9+ (verified with 2.9.10) / unzip / ffmpeg

### Installation & Running

1. **Clone the repository**

```bash
git clone https://github.com/asadahimeka/pxve-api.git
cd pxve-api
```

2. **Configure environment variables**

```bash
cp .env.example .env
# Edit the .env file and fill in the required configuration
```

3. **Run in development mode**

```bash
deno task dev
```

4. **Run in production mode**

```bash
deno task start
```

### Docker Deployment

```bash
# Build image
docker build -t pxve-api .

# Run container
docker run -d -p 3021:3021 --env-file .env pxve-api
```

### Vercel Deployment

The root `Dockerfile` and `vercel.json` deploy through the Vercel Container Runtime (Beta); the image includes `unzip` / `ffmpeg` and pre-caches Deno dependencies.

```bash
vercel link --project pxve-api
vercel env add PORT production   # set value to 3021
vercel deploy --prod
```

> Set the Vercel project environment variable `PORT=3021` so traffic is routed to the container port. If you configure shared credentials (`PIXIV_COOKIE`, etc.), also set `API_TOKEN` or `ALLOW_PUBLIC_SHARED_CREDENTIALS=1`, and configure `ACCEPT_DOMAINS` as needed.

## 📝 Configuration

### Basic Configuration

| Environment Variable | Description                    | Default |
| -------------------- | ------------------------------ | ------- |
| `PORT`               | Service listening port         | `3021`  |
| `ENABLE_CACHE`       | Enable GET request cache (1/0) | `0`     |

### Security Configuration

| Environment Variable | Description |
| -------------------- | ----------- |
| `ACCEPT_DOMAINS` | Request origin domain whitelist (comma-separated). Empty means same-origin only |
| `CORS_ALLOW_ALL` | Set to `1` to explicitly allow every origin (dangerous: reflects any Origin with credentials) |
| `UA_BLACKLIST` | User-Agent blacklist (comma-separated) |
| `API_TOKEN` | Gateway access token; when set all non-doc endpoints require `Authorization: Bearer <Token>` or `X-Api-Token` |
| `ALLOW_PUBLIC_SHARED_CREDENTIALS` | Allow unauthenticated use of server-side shared credentials (default `0`; configure `API_TOKEN` instead) |

> Secure default: if any server-side shared credential is configured (`PIXIV_COOKIE`, `PIXIV_ACCOUNT_TOKEN`, `SAUCENAO_API_KEY`, `SILICONClOUD_APT_KEY`, `X_MEDIA_COOKIES`, Gelbooru key) and `API_TOKEN` is unset, endpoints that consume those credentials return 403 for anonymous callers unless `ALLOW_PUBLIC_SHARED_CREDENTIALS=1` is explicitly set.

### Pixiv Configuration

| Environment Variable       | Description                             | Required    |
| -------------------------- | --------------------------------------- | ----------- |
| `PIXIV_COOKIE`             | Pixiv Web API Cookie                    | Recommended |
| `PIXIV_ACCOUNT_TOKEN`      | Pixiv App API Refresh Token             | Recommended |
| `PIXIV_ACCOUNT_TOKEN_ALTS` | Backup Refresh Tokens (comma-separated) | Optional    |

### Third-party Service Configuration

| Environment Variable   | Description                   | Usage             |
| ---------------------- | ----------------------------- | ----------------- |
| `HIBIAPI_BASE`         | Backup HibiAPI service domain | API forwarding    |
| `SAUCENAO_API_KEY`     | SauceNAO API Key              | Image search      |
| `SILICONClOUD_APT_KEY` | SiliconFlow API Key           | Novel translation |
| `GELBOORU_API_KEY` / `GELBOORU_USER_ID` | Gelbooru API credentials | PID recovery (source skipped when unset) |
| `YOUDAO_SECRET_KEY` / `YOUDAO_AES_KEY` / `YOUDAO_AES_IV` | Youdao web-translate keys | Novel translation `srv=yd` (errors when unset) |

### CORS Notes

- With `ACCEPT_DOMAINS` empty, only same-origin requests are allowed; arbitrary Origins are no longer reflected. Set `CORS_ALLOW_ALL=1` to explicitly allow all origins (dangerous).
- All user-controlled upstream URLs are fetched through a local pinned-IP egress proxy: DNS is validated once and the socket connects to the validated IP, eliminating the DNS rebinding window.

## 📚 API Documentation

After starting the service, the API documentation can be accessed at:

- **Scalar Docs (Recommended)**: [http://localhost:3021/docs](http://localhost:3021/docs)
- **Swagger UI**: [http://localhost:3021/swagger](http://localhost:3021/swagger)
- **HibiAPI Compatible Docs**: [http://localhost:3021/docs/hibiapi](http://localhost:3021/docs/hibiapi)

## 🔗 API Endpoints

### Pixiv Related

- `GET /api/pixiv/*` - Pixiv App API
- `GET /api/pixivision` - Pixivision API
- `GET /api/pixiv-now/http` - Pixiv Web API
- `GET /api/pixiv-novel-translate` - Novel translation
- `GET /pid` - Find Pixiv images by PID
- `GET /api/pid-recover` - Find Pixiv image mirrors by PID

### Media Processing

- `GET /api/ugoira` - Ugoira animation processing
- `GET /api/webp` - WebP conversion
- `GET /pximg` - pximg image proxy

### Third-party Integrations

- `GET /api/sauce/` - Image search
- `GET /api/ai-image-detect` - AI image detection
- `GET /api/x/media` - Fetch X user media tweets

### Other Endpoints

- `GET /proxy/*` - CORS proxy
- HibiAPI compatible endpoints

## 🛠️ Development Commands

```bash
# Development mode (hot reload)
deno task dev

# Production mode
deno task start

# Type checking
deno task type-check

# Linting
deno task lint

# Cache management
deno task manage-cache
```

## 📁 Project Structure

```
pxve-api/
├── src/
│   ├── app.ts             # Application entry
│   ├── middlewares/       # Middlewares
│   ├── routes/            # Route definitions
│   ├── services/          # Business logic
│   └── lib/               # Utility libraries
├── scripts/               # Script tools
├── public/                # Static assets
├── .env.example           # Environment variable template
├── deno.json              # Deno configuration
├── Dockerfile             # Docker configuration
└── README.md              # Project documentation
```

## 🔧 Tech Stack

- **Runtime**: Deno
- **Framework**: Hono
- **API Documentation**: Swagger UI + Scalar
- **Image Processing**: Sharp
- **HTML Parsing**: Cheerio
- **Data Validation**: Zod
- **Type Safety**: TypeScript

## 🤝 Contributing

Issues and Pull Requests are welcome!

## 🔗 Related Projects

- [Pixiv Viewer](https://github.com/asadahimeka/pixiv-viewer) - Frontend application
- [HibiAPI](https://github.com/mixmoe/HibiAPI) - Reference API implementation

## ⚠️ Notes

1. Please comply with Pixiv's terms of service and relevant laws and regulations
2. Use the API responsibly and avoid excessive requests
3. Some features require corresponding API Keys or Tokens
4. It is recommended to enable caching(Nginx/Cloudflare) in production environments to improve performance

## 📄 License

MIT License

![pxve-api](https://count.nanoka.top/@pxveapighen)
