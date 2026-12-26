import { readFileSync } from "node:fs"
import jsQR from "jsqr"
import { PNG } from "pngjs"
import QRCode from "qrcode"

export async function generateQrSvg(data: string, darkColor = "#111827", lightColor = "#FFFFFF"): Promise<string> {
  return QRCode.toString(data, {
    type: "svg",
    errorCorrectionLevel: "M",
    margin: 2,
    width: 240,
    color: {
      dark: darkColor,
      light: lightColor
    }
  })
}

export async function generateQrPngDataUrl(data: string): Promise<string> {
  return QRCode.toDataURL(data, {
    errorCorrectionLevel: "M",
    margin: 3,
    width: 320,
    color: {
      dark: "#000000",
      light: "#FFFFFF"
    }
  })
}

export function decodeQrFromPngBuffer(buffer: Buffer): string | null {
  const png = PNG.sync.read(buffer)
  const clamped = new Uint8ClampedArray(png.data.buffer, png.data.byteOffset, png.data.byteLength)
  const decoded = jsQR(clamped, png.width, png.height, { inversionAttempts: "attemptBoth" })
  return decoded?.data ?? null
}

export function decodeQrFromPngFile(filePath: string): string | null {
  const buf = readFileSync(filePath)
  return decodeQrFromPngBuffer(buf)
}
