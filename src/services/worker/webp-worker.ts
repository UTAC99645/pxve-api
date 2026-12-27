import sharp from 'sharp'

const MAX_INPUT_PIXELS = Number(Deno.env.get('WEBP_MAX_INPUT_PIXELS') ?? 40_000_000)
const MAX_SIDE = Number(Deno.env.get('WEBP_MAX_SIDE') ?? 4096)

self.onmessage = async event => {
  const { inputBuffer, options = {} } = event.data

  try {
    const webpOpts = { quality: options.quality || 80 }
    let compressedImage
    const image = sharp(new Uint8Array(inputBuffer), {
      limitInputPixels: Number.isFinite(MAX_INPUT_PIXELS) && MAX_INPUT_PIXELS > 0 ? MAX_INPUT_PIXELS : 40_000_000,
      sequentialRead: true,
    })
    if (options.width && options.height) {
      const width = Number(options.width)
      const height = Number(options.height)
      if (!width || !height) {
        throw new Error('Invalid width or height')
      }
      if (width > MAX_SIDE || height > MAX_SIDE) {
        throw new Error('Requested dimensions too large')
      }
      compressedImage = await image
        .resize({
          width,
          height,
          fit: 'inside',
          withoutEnlargement: true,
        })
        .webp(webpOpts)
        .toBuffer()
    } else {
      compressedImage = await image.webp(webpOpts).toBuffer()
    }

    self.postMessage({ status: 'success', data: compressedImage })
  } catch (error: any) {
    self.postMessage({ status: 'error', error: error.message })
  }
}
