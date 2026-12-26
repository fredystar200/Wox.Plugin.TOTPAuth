export type OtpType = "totp" | "hotp" | "steam"
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512"

export interface OtpAccount {
  id: string
  issuer: string
  label: string
  secret: string // Normalized Base32 (uppercase, no spaces or padding)
  type: OtpType
  algorithm: OtpAlgorithm
  digits: number // 5 for Steam, typically 6 or 8 for TOTP/HOTP (4-10 supported)
  period: number // seconds, typically 30 or 60 (for TOTP/Steam)
  counter: number // for HOTP
  group?: string
  note?: string
  favorite?: boolean
  usageCount?: number
  lastUsedAt?: number // unix ms
  createdAt: number // unix ms
  updatedAt: number // unix ms
}

export type OtpAccountInput = {
  issuer?: string
  label?: string
  secret: string
  type?: OtpType
  algorithm?: OtpAlgorithm
  digits?: number
  period?: number
  counter?: number
  group?: string
  note?: string
  favorite?: boolean
}

export interface VaultData {
  version: 1
  accounts: OtpAccount[]
}

export interface EncryptedVaultEnvelope {
  format: "wox-totp-encrypted"
  version: 1
  kdf: {
    name: "scrypt"
    N: number
    r: number
    p: number
    salt: string // hex
    dkLen: number
  }
  cipher: {
    name: "aes-256-gcm"
    iv: string // hex
    tag: string // hex
  }
  ciphertext: string // base64
}

export interface PlainVaultEnvelope {
  format: "wox-totp-plain"
  version: 1
  data: VaultData
}

export type StoredVaultFile = EncryptedVaultEnvelope | PlainVaultEnvelope

export interface ImportResult {
  format: string
  accounts: OtpAccountInput[]
  warnings: string[]
  requiresPassword?: boolean
}

export type DefaultActionMode = "copy" | "paste" | "copy_and_paste"

export interface PluginSettings {
  defaultAction: DefaultActionMode
  groupCodeDigits: boolean
  clipboardClearSeconds: number
  showNextCode: boolean
  privacyMode: boolean
  autoLockMinutes: number
  copyWithoutSpaces: boolean
  advanceHotpOnCopy: boolean
  previewMode: "card" | "compact"
}

export const DEFAULT_SETTINGS: PluginSettings = {
  defaultAction: "copy",
  groupCodeDigits: true,
  clipboardClearSeconds: 30,
  showNextCode: true,
  privacyMode: false,
  autoLockMinutes: 15,
  copyWithoutSpaces: true,
  advanceHotpOnCopy: true,
  previewMode: "card"
}
