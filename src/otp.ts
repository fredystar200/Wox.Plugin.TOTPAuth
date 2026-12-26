import { createHmac, randomUUID } from "node:crypto"
import type { OtpAccount, OtpAccountInput, OtpAlgorithm, OtpType } from "./types"

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
const BASE32_LOOKUP = new Map<string, number>()
for (let i = 0; i < BASE32_ALPHABET.length; i++) {
  BASE32_LOOKUP.set(BASE32_ALPHABET[i], i)
}

const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"

export function normalizeBase32(input: string): string {
  return input
    .toUpperCase()
    .replace(/[\s\-_=]+/g, "")
    .replace(/0/g, "O")
    .replace(/1/g, "I")
}

export function isValidBase32(input: string): boolean {
  const clean = normalizeBase32(input)
  if (clean.length === 0) return false
  for (const ch of clean) {
    if (!BASE32_LOOKUP.has(ch)) return false
  }
  return true
}

export function decodeBase32(input: string): Buffer {
  const clean = normalizeBase32(input)
  if (clean.length === 0) {
    throw new Error("OTP secret is empty.")
  }

  let bits = 0
  let value = 0
  const output: number[] = []

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]
    const idx = BASE32_LOOKUP.get(ch)
    if (idx === undefined) {
      throw new Error(`Invalid Base32 character '${ch}' in secret.`)
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }

  return Buffer.from(output)
}

export function encodeBase32(buffer: Buffer | Uint8Array): string {
  let bits = 0
  let value = 0
  let result = ""

  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i]
    bits += 8
    while (bits >= 5) {
      result += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }

  if (bits > 0) {
    result += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  }

  return result
}

export function normalizeAlgorithm(algo?: string): OtpAlgorithm {
  const upper = (algo ?? "SHA1").toUpperCase().replace(/[^A-Z0-9]/g, "")
  if (upper === "SHA256" || upper === "HMACSHA256") return "SHA256"
  if (upper === "SHA512" || upper === "HMACSHA512") return "SHA512"
  return "SHA1"
}

export function normalizeType(type?: string, issuer?: string, uri?: string): OtpType {
  const lower = (type ?? "").toLowerCase()
  if (lower === "steam" || (uri && uri.toLowerCase().startsWith("steam://"))) return "steam"
  if (lower === "hotp") return "hotp"
  if ((issuer ?? "").toLowerCase() === "steam" && lower === "totp") return "totp"
  return "totp"
}

function hmacAlgoName(algorithm: OtpAlgorithm): "sha1" | "sha256" | "sha512" {
  switch (algorithm) {
    case "SHA256":
      return "sha256"
    case "SHA512":
      return "sha512"
    default:
      return "sha1"
  }
}

export function computeCounterBuffer(counter: number | bigint): Buffer {
  const buf = Buffer.alloc(8)
  buf.writeBigUInt64BE(BigInt(Math.max(0, Number(counter))), 0)
  return buf
}

export function generateHotp(
  secretBase32: string,
  counter: number | bigint,
  digits = 6,
  algorithm: OtpAlgorithm = "SHA1"
): string {
  const key = decodeBase32(secretBase32)
  const counterBuf = computeCounterBuffer(counter)
  const digest = createHmac(hmacAlgoName(algorithm), key).update(counterBuf).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binCode =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)
  const safeDigits = Math.min(Math.max(Math.trunc(digits), 4), 10)
  const mod = 10 ** safeDigits
  return (binCode % mod).toString().padStart(safeDigits, "0")
}

export function generateSteamCode(secretBase32: string, timestampMs = Date.now(), period = 30): string {
  const key = decodeBase32(secretBase32)
  const step = Math.floor(timestampMs / 1000 / Math.max(1, period))
  const counterBuf = computeCounterBuffer(step)
  const digest = createHmac("sha1", key).update(counterBuf).digest()
  const offset = digest[digest.length - 1] & 0x0f
  let fullCode =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)

  let code = ""
  for (let i = 0; i < 5; i++) {
    code += STEAM_ALPHABET[fullCode % STEAM_ALPHABET.length]
    fullCode = Math.floor(fullCode / STEAM_ALPHABET.length)
  }
  return code
}

export interface GeneratedOtp {
  code: string
  nextCode?: string
  remainingSeconds: number
  period: number
  progress: number // 0..1 fraction remaining
  counter: number
}

export function generateOtp(account: OtpAccount, timestampMs = Date.now()): GeneratedOtp {
  if (account.type === "hotp") {
    return {
      code: generateHotp(account.secret, account.counter, account.digits, account.algorithm),
      nextCode: generateHotp(account.secret, account.counter + 1, account.digits, account.algorithm),
      remainingSeconds: 0,
      period: 0,
      progress: 1,
      counter: account.counter
    }
  }

  const period = Math.max(1, account.period || 30)
  const epochSec = timestampMs / 1000
  const step = Math.floor(epochSec / period)
  const elapsed = epochSec - step * period
  const remainingExact = Math.max(0, period - elapsed)
  const remainingSeconds = Math.max(1, Math.ceil(remainingExact))
  const progress = Math.min(1, Math.max(0, remainingExact / period))

  if (account.type === "steam") {
    return {
      code: generateSteamCode(account.secret, timestampMs, period),
      nextCode: generateSteamCode(account.secret, timestampMs + period * 1000, period),
      remainingSeconds,
      period,
      progress,
      counter: step
    }
  }

  return {
    code: generateHotp(account.secret, step, account.digits, account.algorithm),
    nextCode: generateHotp(account.secret, step + 1, account.digits, account.algorithm),
    remainingSeconds,
    period,
    progress,
    counter: step
  }
}

export function formatOtpCode(code: string, groupDigits = true, privacyMode = false): string {
  if (privacyMode) {
    if (!groupDigits) return "•".repeat(code.length)
    if (code.length === 6) return "••• •••"
    if (code.length === 8) return "•••• ••••"
    if (code.length === 5) return "•••••"
    return "•".repeat(code.length)
  }
  if (!groupDigits) return code
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`
  if (code.length === 7) return `${code.slice(0, 3)} ${code.slice(3)}`
  if (code.length === 10) return `${code.slice(0, 5)} ${code.slice(5)}`
  return code
}

export function parseOtpAuthUri(raw: string): OtpAccountInput {
  const trimmed = raw.trim()

  // Handle Bitwarden-style steam://SECRET
  if (trimmed.toLowerCase().startsWith("steam://")) {
    const secret = normalizeBase32(trimmed.slice("steam://".length).split("?")[0])
    if (!isValidBase32(secret)) {
      throw new Error("Invalid Steam Guard secret.")
    }
    return {
      issuer: "Steam",
      label: "Steam Guard",
      secret,
      type: "steam",
      algorithm: "SHA1",
      digits: 5,
      period: 30
    }
  }

  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error("Invalid otpauth:// URI.")
  }

  if (parsed.protocol !== "otpauth:") {
    throw new Error(`Unsupported URI scheme: ${parsed.protocol}`)
  }

  const hostType = parsed.hostname.toLowerCase()
  if (hostType !== "totp" && hostType !== "hotp") {
    throw new Error(`Unsupported OTP type: ${hostType}`)
  }

  const secretParam = parsed.searchParams.get("secret") ?? ""
  const secret = normalizeBase32(secretParam)
  if (!isValidBase32(secret)) {
    throw new Error("URI does not contain a valid Base32 secret.")
  }

  let pathLabel = parsed.pathname.startsWith("/") ? parsed.pathname.slice(1) : parsed.pathname
  try {
    pathLabel = decodeURIComponent(pathLabel)
  } catch {
    // Keep raw path label if percent-encoding is malformed
  }

  let issuerFromPath = ""
  let accountLabel = pathLabel.trim()
  const colonIdx = pathLabel.indexOf(":")
  if (colonIdx !== -1) {
    issuerFromPath = pathLabel.slice(0, colonIdx).trim()
    accountLabel = pathLabel.slice(colonIdx + 1).trim()
  }

  const issuerParam = (parsed.searchParams.get("issuer") ?? "").trim()
  const issuer = issuerParam || issuerFromPath || accountLabel || "Account"
  const label = accountLabel || issuerParam || ""

  const encoderParam = (parsed.searchParams.get("encoder") ?? "").toLowerCase()
  const isSteam = encoderParam === "steam" || (issuer.toLowerCase() === "steam" && parsed.searchParams.get("digits") === "5")

  const algorithm = normalizeAlgorithm(parsed.searchParams.get("algorithm") ?? "SHA1")
  const digitsRaw = Number.parseInt(parsed.searchParams.get("digits") ?? "", 10)
  const digits = isSteam ? 5 : Number.isFinite(digitsRaw) && digitsRaw >= 4 && digitsRaw <= 10 ? digitsRaw : 6
  const periodRaw = Number.parseInt(parsed.searchParams.get("period") ?? "", 10)
  const period = Number.isFinite(periodRaw) && periodRaw > 0 && periodRaw <= 300 ? periodRaw : 30
  const counterRaw = Number.parseInt(parsed.searchParams.get("counter") ?? "", 10)
  const counter = Number.isFinite(counterRaw) && counterRaw >= 0 ? counterRaw : 0

  return {
    issuer,
    label,
    secret,
    type: isSteam ? "steam" : hostType === "hotp" ? "hotp" : "totp",
    algorithm,
    digits,
    period,
    counter
  }
}

export function buildOtpAuthUri(account: OtpAccount): string {
  const schemeType = account.type === "hotp" ? "hotp" : "totp"
  const issuer = (account.issuer || "").trim()
  const label = (account.label || "").trim()
  const fullLabel = issuer && label && issuer.toLowerCase() !== label.toLowerCase() ? `${issuer}:${label}` : issuer || label || "Account"

  const params = new URLSearchParams()
  params.set("secret", normalizeBase32(account.secret))
  if (issuer) params.set("issuer", issuer)
  if (account.type === "steam") {
    params.set("encoder", "steam")
    params.set("digits", "5")
    params.set("period", String(account.period || 30))
  } else {
    params.set("algorithm", account.algorithm || "SHA1")
    params.set("digits", String(account.digits || 6))
    if (account.type === "hotp") {
      params.set("counter", String(Math.max(0, account.counter || 0)))
    } else {
      params.set("period", String(account.period || 30))
    }
  }

  return `otpauth://${schemeType}/${encodeURIComponent(fullLabel)}?${params.toString()}`
}

export function normalizeAccount(input: OtpAccountInput, existing?: OtpAccount): OtpAccount {
  const now = Date.now()
  const secret = normalizeBase32(input.secret)
  if (!isValidBase32(secret)) {
    throw new Error("Invalid Base32 secret key.")
  }

  const type: OtpType = input.type ?? "totp"
  const algorithm: OtpAlgorithm = type === "steam" ? "SHA1" : normalizeAlgorithm(input.algorithm)
  const digits = type === "steam" ? 5 : Math.min(Math.max(Math.trunc(input.digits ?? 6), 4), 10)
  const period = Math.min(Math.max(Math.trunc(input.period ?? 30), 1), 300)
  const counter = Math.max(0, Math.trunc(input.counter ?? 0))
  const issuer = (input.issuer ?? "").trim() || (input.label ?? "").trim() || "Account"
  const label = (input.label ?? "").trim()

  return {
    id: existing?.id ?? randomUUID(),
    issuer,
    label,
    secret,
    type,
    algorithm,
    digits,
    period,
    counter,
    group: (input.group ?? existing?.group ?? "").trim() || undefined,
    note: (input.note ?? existing?.note ?? "").trim() || undefined,
    favorite: input.favorite ?? existing?.favorite ?? false,
    usageCount: existing?.usageCount ?? 0,
    lastUsedAt: existing?.lastUsedAt,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now
  }
}

export function accountDisplayTitle(account: OtpAccount): string {
  return account.issuer || account.label || "Account"
}

export function accountDedupeKey(input: Pick<OtpAccountInput, "secret" | "type" | "issuer" | "label" | "digits" | "algorithm" | "period">): string {
  return [
    normalizeBase32(input.secret),
    input.type ?? "totp",
    normalizeAlgorithm(input.algorithm),
    input.digits ?? 6,
    input.period ?? 30
  ].join("|")
}
