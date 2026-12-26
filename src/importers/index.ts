import { existsSync, readFileSync } from "node:fs"
import { extname } from "node:path"
import { parseOtpAuthUri } from "../otp"
import { decodeQrFromPngBuffer } from "../qr"
import type { ImportResult, OtpAccountInput } from "../types"
import { tryDecryptAndOtpBinary, tryImportJson } from "./apps"
import { tryImportCsv } from "./csv"
import { parseGoogleMigrationUri } from "./protobuf"

export function importFromText(text: string, password?: string): ImportResult {
  const trimmed = text.replace(/^\uFEFF/, "").trim()
  if (!trimmed) {
    throw new Error("Import input is empty.")
  }

  // 1. Check JSON backup formats (Wox, Aegis, 2FAS, FreeOTP/+, Bitwarden, Proton, Raivo, andOTP)
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    const jsonResult = tryImportJson(trimmed, password)
    if (jsonResult) return jsonResult
  }

  // 2. Check URI lines: otpauth://, otpauth-migration://, steam://
  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"))

  const uriAccounts: OtpAccountInput[] = []
  const uriWarnings: string[] = []
  let foundUriScheme = false

  for (const line of lines) {
    if (line.toLowerCase().startsWith("otpauth-migration://")) {
      foundUriScheme = true
      try {
        uriAccounts.push(...parseGoogleMigrationUri(line))
      } catch (err) {
        uriWarnings.push((err as Error).message)
      }
    } else if (line.toLowerCase().startsWith("otpauth://") || line.toLowerCase().startsWith("steam://")) {
      foundUriScheme = true
      try {
        uriAccounts.push(parseOtpAuthUri(line))
      } catch (err) {
        uriWarnings.push((err as Error).message)
      }
    }
  }

  if (foundUriScheme) {
    const format = trimmed.toLowerCase().includes("otpauth-migration://")
      ? "Google Authenticator Migration"
      : "otpauth:// URI List (Ente / Universal)"
    return { format, accounts: uriAccounts, warnings: uriWarnings }
  }

  // 3. Check CSV (Microsoft Auth, KeePassXC, 1Password, LastPass, Dashlane, Generic)
  const csvResult = tryImportCsv(trimmed)
  if (csvResult) return csvResult

  throw new Error(
    "Unrecognized format. Supported: otpauth://, otpauth-migration:// (Google Auth), Aegis, 2FAS, andOTP, FreeOTP/+, Bitwarden, Proton, Raivo, Ente (.txt), CSV, and PNG QR codes."
  )
}

export function importFromFile(filePath: string, password?: string): ImportResult {
  const cleanedPath = filePath.trim().replace(/^["']|["']$/g, "")
  if (!existsSync(cleanedPath)) {
    throw new Error(`File not found: ${cleanedPath}`)
  }

  const ext = extname(cleanedPath).toLowerCase()
  const rawBuffer = readFileSync(cleanedPath)

  // PNG QR Code image
  if (ext === ".png" || (rawBuffer.length >= 8 && rawBuffer[0] === 0x89 && rawBuffer[1] === 0x50 && rawBuffer[2] === 0x4e && rawBuffer[3] === 0x47)) {
    const decoded = decodeQrFromPngBuffer(rawBuffer)
    if (!decoded) {
      throw new Error("No QR code found in the PNG image.")
    }
    const res = importFromText(decoded, password)
    res.format = `QR Image (${res.format})`
    return res
  }

  // Encrypted andOTP binary backup (.aes)
  if (ext === ".aes") {
    const res = tryDecryptAndOtpBinary(rawBuffer, password)
    if (res) return res
  }

  // Try UTF-8 text (JSON, 2FAS, TXT, CSV)
  const text = rawBuffer.toString("utf8")
  try {
    return importFromText(text, password)
  } catch (err) {
    // Fallback check for binary andOTP file with unknown extension
    if (rawBuffer.includes(0x00)) {
      const binRes = tryDecryptAndOtpBinary(rawBuffer, password)
      if (binRes) return binRes
    }
    throw err
  }
}

export const SUPPORTED_IMPORT_APPS = [
  "Google Authenticator (QR / otpauth-migration://)",
  "Aegis Authenticator (Plain & Encrypted JSON)",
  "2FAS Authenticator (.2fas Plain & Encrypted)",
  "andOTP (Plain JSON & Encrypted .json.aes)",
  "FreeOTP / FreeOTP+ (JSON with signed byte secrets)",
  "Bitwarden / Vaultwarden (Unencrypted JSON)",
  "Proton Authenticator (JSON export)",
  "Raivo OTP (JSON export)",
  "Ente Auth (Plaintext otpauth:// .txt)",
  "Microsoft / 1Password / KeePassXC / Dashlane / Generic CSV",
  "QR Code Screenshots & PNG Image Files"
]
