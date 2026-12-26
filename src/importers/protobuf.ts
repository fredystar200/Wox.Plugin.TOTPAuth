import { encodeBase32 } from "../otp"
import type { OtpAccountInput, OtpAlgorithm, OtpType } from "../types"

function readVarint(buf: Uint8Array, offset: number): { value: bigint; nextOffset: number } {
  let result = 0n
  let shift = 0n
  let pos = offset

  while (pos < buf.length) {
    const byte = buf[pos++]
    result |= BigInt(byte & 0x7f) << shift
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos }
    }
    shift += 7n
    if (shift > 70n) {
      throw new Error("Invalid protobuf varint.")
    }
  }
  throw new Error("Unexpected end of protobuf buffer while reading varint.")
}

function readLengthDelimited(buf: Uint8Array, offset: number): { slice: Uint8Array; nextOffset: number } {
  const { value, nextOffset } = readVarint(buf, offset)
  const len = Number(value)
  if (!Number.isSafeInteger(len) || len < 0 || nextOffset + len > buf.length) {
    throw new Error("Invalid protobuf length-delimited field.")
  }
  return {
    slice: buf.subarray(nextOffset, nextOffset + len),
    nextOffset: nextOffset + len
  }
}

function skipField(buf: Uint8Array, offset: number, wireType: number): number {
  switch (wireType) {
    case 0: // varint
      return readVarint(buf, offset).nextOffset
    case 1: // 64-bit
      return offset + 8
    case 2: // length-delimited
      return readLengthDelimited(buf, offset).nextOffset
    case 5: // 32-bit
      return offset + 4
    default:
      throw new Error(`Unsupported protobuf wire type: ${wireType}`)
  }
}

function decodeAlgorithm(val: number): OtpAlgorithm {
  switch (val) {
    case 2:
      return "SHA256"
    case 3:
      return "SHA512"
    default:
      return "SHA1"
  }
}

function decodeDigits(val: number): number {
  return val === 2 ? 8 : 6
}

function decodeType(val: number): OtpType {
  return val === 1 ? "hotp" : "totp"
}

function parseOtpParameters(buf: Uint8Array): OtpAccountInput | null {
  let offset = 0
  let secretBytes: Uint8Array | null = null
  let name = ""
  let issuer = ""
  let algorithm: OtpAlgorithm = "SHA1"
  let digits = 6
  let type: OtpType = "totp"
  let counter = 0

  while (offset < buf.length) {
    const tag = readVarint(buf, offset)
    offset = tag.nextOffset
    const fieldNumber = Number(tag.value >> 3n)
    const wireType = Number(tag.value & 0x07n)

    if (fieldNumber === 1 && wireType === 2) {
      const f = readLengthDelimited(buf, offset)
      secretBytes = f.slice
      offset = f.nextOffset
    } else if (fieldNumber === 2 && wireType === 2) {
      const f = readLengthDelimited(buf, offset)
      name = Buffer.from(f.slice).toString("utf8").trim()
      offset = f.nextOffset
    } else if (fieldNumber === 3 && wireType === 2) {
      const f = readLengthDelimited(buf, offset)
      issuer = Buffer.from(f.slice).toString("utf8").trim()
      offset = f.nextOffset
    } else if (fieldNumber === 4 && wireType === 0) {
      const v = readVarint(buf, offset)
      algorithm = decodeAlgorithm(Number(v.value))
      offset = v.nextOffset
    } else if (fieldNumber === 5 && wireType === 0) {
      const v = readVarint(buf, offset)
      digits = decodeDigits(Number(v.value))
      offset = v.nextOffset
    } else if (fieldNumber === 6 && wireType === 0) {
      const v = readVarint(buf, offset)
      type = decodeType(Number(v.value))
      offset = v.nextOffset
    } else if (fieldNumber === 7 && wireType === 0) {
      const v = readVarint(buf, offset)
      counter = Number(v.value)
      offset = v.nextOffset
    } else {
      offset = skipField(buf, offset, wireType)
    }
  }

  if (!secretBytes || secretBytes.length === 0) {
    return null
  }

  let finalIssuer = issuer
  let finalLabel = name
  const colonIdx = name.indexOf(":")
  if (colonIdx !== -1) {
    if (!finalIssuer) {
      finalIssuer = name.slice(0, colonIdx).trim()
    }
    finalLabel = name.slice(colonIdx + 1).trim()
  }

  return {
    issuer: finalIssuer || finalLabel || "Account",
    label: finalLabel,
    secret: encodeBase32(secretBytes),
    type,
    algorithm,
    digits,
    period: 30,
    counter: Math.max(0, counter)
  }
}

export function parseGoogleMigrationUri(uri: string): OtpAccountInput[] {
  const trimmed = uri.trim()
  let dataParam = ""

  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== "otpauth-migration:") {
      throw new Error("Not a Google Authenticator migration URI.")
    }
    dataParam = parsed.searchParams.get("data") ?? ""
  } catch {
    const match = trimmed.match(/[?&]data=([^&\s]+)/i)
    if (!match) {
      throw new Error("Invalid otpauth-migration:// URI (missing data parameter).")
    }
    dataParam = decodeURIComponent(match[1])
  }

  if (!dataParam) {
    throw new Error("Google Authenticator migration URI has empty data parameter.")
  }

  // Handle URL-safe base64 and spaces turned from '+'
  const normalizedB64 = dataParam.replace(/\s/g, "+").replace(/-/g, "+").replace(/_/g, "/")
  const payload = Buffer.from(normalizedB64, "base64")
  const accounts: OtpAccountInput[] = []
  let offset = 0

  while (offset < payload.length) {
    const tag = readVarint(payload, offset)
    offset = tag.nextOffset
    const fieldNumber = Number(tag.value >> 3n)
    const wireType = Number(tag.value & 0x07n)

    if (fieldNumber === 1 && wireType === 2) {
      const f = readLengthDelimited(payload, offset)
      offset = f.nextOffset
      const acc = parseOtpParameters(f.slice)
      if (acc) accounts.push(acc)
    } else {
      offset = skipField(payload, offset, wireType)
    }
  }

  return accounts
}
