import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto"
import type { EncryptedVaultEnvelope, VaultData } from "./types"

export const DEFAULT_SCRYPT_N = 32768
export const DEFAULT_SCRYPT_R = 8
export const DEFAULT_SCRYPT_P = 1
export const KEY_LENGTH = 32

function scryptMaxMem(n: number, r: number, p: number): number {
  return Math.max(64 * 1024 * 1024, 256 * n * r * Math.max(1, p))
}

export function deriveKey(
  password: string,
  salt: Buffer,
  N = DEFAULT_SCRYPT_N,
  r = DEFAULT_SCRYPT_R,
  p = DEFAULT_SCRYPT_P,
  dkLen = KEY_LENGTH
): Buffer {
  return scryptSync(password, salt, dkLen, { N, r, p, maxmem: scryptMaxMem(N, r, p) })
}

export function encryptVaultWithKey(
  data: VaultData,
  key: Buffer,
  kdfParams: EncryptedVaultEnvelope["kdf"]
): EncryptedVaultEnvelope {
  const iv = randomBytes(12)
  const cipher = createCipheriv("aes-256-gcm", key, iv)
  const plaintext = Buffer.from(JSON.stringify(data), "utf8")
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()

  return {
    format: "wox-totp-encrypted",
    version: 1,
    kdf: kdfParams,
    cipher: {
      name: "aes-256-gcm",
      iv: iv.toString("hex"),
      tag: tag.toString("hex")
    },
    ciphertext: encrypted.toString("base64")
  }
}

export function encryptVaultWithPassword(
  data: VaultData,
  password: string
): { envelope: EncryptedVaultEnvelope; key: Buffer; kdf: EncryptedVaultEnvelope["kdf"] } {
  const salt = randomBytes(32)
  const kdf: EncryptedVaultEnvelope["kdf"] = {
    name: "scrypt",
    N: DEFAULT_SCRYPT_N,
    r: DEFAULT_SCRYPT_R,
    p: DEFAULT_SCRYPT_P,
    salt: salt.toString("hex"),
    dkLen: KEY_LENGTH
  }
  const key = deriveKey(password, salt, kdf.N, kdf.r, kdf.p, kdf.dkLen)
  const envelope = encryptVaultWithKey(data, key, kdf)
  return { envelope, key, kdf }
}

export function decryptVaultWithPassword(
  envelope: EncryptedVaultEnvelope,
  password: string
): { data: VaultData; key: Buffer } {
  if (envelope.format !== "wox-totp-encrypted" || envelope.kdf.name !== "scrypt" || envelope.cipher.name !== "aes-256-gcm") {
    throw new Error("Unsupported encrypted vault format.")
  }

  const salt = Buffer.from(envelope.kdf.salt, "hex")
  const iv = Buffer.from(envelope.cipher.iv, "hex")
  const tag = Buffer.from(envelope.cipher.tag, "hex")
  const ciphertext = Buffer.from(envelope.ciphertext, "base64")
  const key = deriveKey(password, salt, envelope.kdf.N, envelope.kdf.r, envelope.kdf.p, envelope.kdf.dkLen || KEY_LENGTH)

  let plaintext: Buffer
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv)
    decipher.setAuthTag(tag)
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    key.fill(0)
    throw new Error("Incorrect master password or corrupted vault file.")
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(plaintext.toString("utf8"))
  } catch {
    key.fill(0)
    throw new Error("Decrypted vault data is not valid JSON.")
  }

  const candidate = parsed as Partial<VaultData>
  if (!candidate || !Array.isArray(candidate.accounts)) {
    key.fill(0)
    throw new Error("Decrypted vault has an unexpected schema.")
  }

  return {
    data: {
      version: 1,
      accounts: candidate.accounts
    },
    key
  }
}

export function isEncryptedVaultEnvelope(obj: unknown): obj is EncryptedVaultEnvelope {
  if (!obj || typeof obj !== "object") return false
  const rec = obj as Record<string, unknown>
  return rec.format === "wox-totp-encrypted" && typeof rec.ciphertext === "string" && typeof rec.kdf === "object" && typeof rec.cipher === "object"
}
