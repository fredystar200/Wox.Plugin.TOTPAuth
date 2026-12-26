import { createDecipheriv, pbkdf2Sync, scryptSync } from "node:crypto"
import { decryptVaultWithPassword, isEncryptedVaultEnvelope } from "../crypto"
import { encodeBase32, isValidBase32, normalizeAlgorithm, normalizeBase32, parseOtpAuthUri } from "../otp"
import type { ImportResult, OtpAccountInput, OtpType } from "../types"

function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null
}

function asString(v: unknown): string {
  return typeof v === "string" ? v.trim() : ""
}

function asNumber(v: unknown, fallback: number): number {
  if (typeof v === "number" && Number.isFinite(v)) return v
  if (typeof v === "string") {
    const parsed = Number.parseInt(v, 10)
    if (Number.isFinite(parsed)) return parsed
  }
  return fallback
}

function parseAegisEntries(dbObj: Record<string, unknown>): ImportResult {
  const entries = Array.isArray(dbObj.entries) ? dbObj.entries : []
  const groupNames = new Map<string, string>()
  if (Array.isArray(dbObj.groups)) {
    for (const g of dbObj.groups) {
      const gr = asRecord(g)
      if (gr && typeof gr.uuid === "string" && typeof gr.name === "string") {
        groupNames.set(gr.uuid, gr.name.trim())
      }
    }
  }

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []

  for (const item of entries) {
    const entry = asRecord(item)
    const info = entry ? asRecord(entry.info) : null
    if (!entry || !info) continue

    const secret = normalizeBase32(asString(info.secret))
    if (!isValidBase32(secret)) {
      warnings.push(`Skipped Aegis entry "${asString(entry.issuer) || asString(entry.name)}": invalid secret`)
      continue
    }

    const rawType = asString(entry.type).toLowerCase()
    const type: OtpType = rawType === "steam" ? "steam" : rawType === "hotp" ? "hotp" : "totp"
    const groupIds = Array.isArray(entry.groups) ? entry.groups : []
    const firstGroup = groupIds.length > 0 && typeof groupIds[0] === "string" ? groupNames.get(groupIds[0]) : undefined

    accounts.push({
      issuer: asString(entry.issuer) || asString(entry.name) || "Account",
      label: asString(entry.name),
      secret,
      type,
      algorithm: normalizeAlgorithm(asString(info.algo) || "SHA1"),
      digits: type === "steam" ? 5 : asNumber(info.digits, 6),
      period: asNumber(info.period, 30),
      counter: asNumber(info.counter, 0),
      group: firstGroup,
      note: asString(entry.note) || undefined,
      favorite: entry.favorite === true
    })
  }

  return { format: "Aegis Authenticator", accounts, warnings }
}

function tryDecryptAegis(root: Record<string, unknown>, password?: string): ImportResult | null {
  const header = asRecord(root.header)
  if (!header || !Array.isArray(header.slots) || typeof root.db !== "string") return null

  if (!password) {
    return {
      format: "Aegis Authenticator (Encrypted)",
      accounts: [],
      warnings: ["This Aegis backup is encrypted. Please provide the backup password."],
      requiresPassword: true
    }
  }

  const headerParams = asRecord(header.params)
  if (!headerParams) throw new Error("Invalid Aegis encrypted header params.")

  const dbNonce = Buffer.from(asString(headerParams.nonce), "hex")
  const dbTag = Buffer.from(asString(headerParams.tag), "hex")
  const dbCipher = Buffer.from(root.db, "base64")

  let masterKey: Buffer | null = null
  for (const rawSlot of header.slots) {
    const slot = asRecord(rawSlot)
    if (!slot || slot.type !== 1) continue
    const keyParams = asRecord(slot.key_params)
    if (!keyParams) continue

    const n = asNumber(slot.n, 32768)
    const r = asNumber(slot.r, 8)
    const p = asNumber(slot.p, 1)
    const salt = Buffer.from(asString(slot.salt), "hex")
    const derived = scryptSync(password, salt, 32, { N: n, r, p, maxmem: Math.max(64 * 1024 * 1024, 256 * n * r * p) })
    try {
      const decipher = createDecipheriv("aes-256-gcm", derived, Buffer.from(asString(keyParams.nonce), "hex"))
      decipher.setAuthTag(Buffer.from(asString(keyParams.tag), "hex"))
      masterKey = Buffer.concat([decipher.update(Buffer.from(asString(slot.key), "hex")), decipher.final()])
      break
    } catch {
      // Try next password slot
    } finally {
      derived.fill(0)
    }
  }

  if (!masterKey) {
    throw new Error("Incorrect password for encrypted Aegis backup.")
  }

  let dbPlain: string
  try {
    const decipher = createDecipheriv("aes-256-gcm", masterKey, dbNonce)
    decipher.setAuthTag(dbTag)
    dbPlain = Buffer.concat([decipher.update(dbCipher), decipher.final()]).toString("utf8")
  } catch {
    throw new Error("Failed to decrypt Aegis vault payload.")
  } finally {
    masterKey.fill(0)
  }

  const dbObj = asRecord(JSON.parse(dbPlain))
  if (!dbObj) throw new Error("Decrypted Aegis payload is not an object.")
  const res = parseAegisEntries(dbObj)
  res.format = "Aegis Authenticator (Encrypted)"
  return res
}

function parse2FasServices(services: unknown[], groupsRaw: unknown[]): ImportResult {
  const groupNames = new Map<string, string>()
  for (const g of groupsRaw) {
    const gr = asRecord(g)
    if (gr && typeof gr.id === "string" && typeof gr.name === "string") {
      groupNames.set(gr.id, gr.name.trim())
    }
  }

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []

  for (const item of services) {
    const svc = asRecord(item)
    const otp = svc ? asRecord(svc.otp) : null
    if (!svc) continue

    const secret = normalizeBase32(asString(svc.secret))
    if (!isValidBase32(secret)) {
      warnings.push(`Skipped 2FAS service "${asString(svc.name)}": invalid secret`)
      continue
    }

    const tokenType = asString(otp?.tokenType).toUpperCase()
    const type: OtpType = tokenType === "STEAM" ? "steam" : tokenType === "HOTP" ? "hotp" : "totp"
    const groupId = typeof svc.groupId === "string" ? groupNames.get(svc.groupId) : undefined

    accounts.push({
      issuer: asString(svc.name) || asString(otp?.account) || "Account",
      label: asString(otp?.account) || asString(otp?.label),
      secret,
      type,
      algorithm: normalizeAlgorithm(asString(otp?.algorithm) || "SHA1"),
      digits: type === "steam" ? 5 : asNumber(otp?.digits, 6),
      period: asNumber(otp?.period, 30),
      counter: asNumber(otp?.counter, 0),
      group: groupId
    })
  }

  return { format: "2FAS Authenticator", accounts, warnings }
}

function tryDecrypt2Fas(root: Record<string, unknown>, password?: string): ImportResult | null {
  if (typeof root.servicesEncrypted !== "string") return null
  if (!password) {
    return {
      format: "2FAS Authenticator (Encrypted)",
      accounts: [],
      warnings: ["This 2FAS backup is encrypted. Please provide the backup password."],
      requiresPassword: true
    }
  }

  const parts = root.servicesEncrypted.split(":")
  if (parts.length < 3) {
    throw new Error("Invalid 2FAS servicesEncrypted format.")
  }

  const dataBuf = Buffer.from(parts[0], "base64")
  const saltBuf = Buffer.from(parts[1], "base64")
  const ivBuf = Buffer.from(parts[2], "base64")

  let ciphertext: Buffer
  let tag: Buffer
  if (parts.length >= 4) {
    ciphertext = dataBuf
    tag = Buffer.from(parts[3], "base64")
  } else {
    if (dataBuf.length < 16) throw new Error("2FAS encrypted payload is too short.")
    ciphertext = dataBuf.subarray(0, dataBuf.length - 16)
    tag = dataBuf.subarray(dataBuf.length - 16)
  }

  const key = pbkdf2Sync(password, saltBuf, 10000, 32, "sha256")
  let plaintext: string
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, ivBuf)
    decipher.setAuthTag(tag)
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8")
  } catch {
    throw new Error("Incorrect password for encrypted 2FAS backup.")
  } finally {
    key.fill(0)
  }

  const services = JSON.parse(plaintext)
  if (!Array.isArray(services)) throw new Error("Decrypted 2FAS payload is not a services array.")
  const groups = Array.isArray(root.groups) ? root.groups : []
  const res = parse2FasServices(services, groups)
  res.format = "2FAS Authenticator (Encrypted)"
  return res
}

function tryImportBitwarden(root: Record<string, unknown>): ImportResult | null {
  if (!Array.isArray(root.items)) return null
  if (root.encrypted === true) {
    return {
      format: "Bitwarden (Encrypted)",
      accounts: [],
      warnings: ["Encrypted Bitwarden exports cannot be imported directly. Export an unencrypted JSON backup or copy individual TOTP URIs."]
    }
  }

  const folderNames = new Map<string, string>()
  if (Array.isArray(root.folders)) {
    for (const f of root.folders) {
      const fr = asRecord(f)
      if (fr && typeof fr.id === "string" && typeof fr.name === "string") {
        folderNames.set(fr.id, fr.name.trim())
      }
    }
  }

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []
  let sawLogin = false

  for (const rawItem of root.items) {
    const item = asRecord(rawItem)
    const login = item ? asRecord(item.login) : null
    if (!item || !login) continue
    sawLogin = true

    const totp = asString(login.totp)
    if (!totp) continue

    const group = typeof item.folderId === "string" ? folderNames.get(item.folderId) : undefined
    const note = asString(item.notes) || undefined
    const favorite = item.favorite === true
    const itemName = asString(item.name)
    const username = asString(login.username)

    if (totp.startsWith("otpauth://") || totp.startsWith("steam://")) {
      try {
        const parsed = parseOtpAuthUri(totp)
        if (!parsed.issuer || parsed.issuer === "Account") parsed.issuer = itemName || parsed.issuer
        if (!parsed.label && username) parsed.label = username
        parsed.group = group
        parsed.note = note
        parsed.favorite = favorite
        accounts.push(parsed)
      } catch (err) {
        warnings.push(`Bitwarden "${itemName}": ${(err as Error).message}`)
      }
    } else {
      const secret = normalizeBase32(totp)
      if (!isValidBase32(secret)) {
        warnings.push(`Bitwarden "${itemName}": invalid Base32 TOTP secret`)
        continue
      }
      accounts.push({
        issuer: itemName || username || "Account",
        label: username,
        secret,
        type: itemName.toLowerCase().includes("steam") ? "totp" : "totp",
        algorithm: "SHA1",
        digits: 6,
        period: 30,
        group,
        note,
        favorite
      })
    }
  }

  if (!sawLogin && accounts.length === 0) return null
  return { format: "Bitwarden / Vaultwarden", accounts, warnings }
}

function tryImportProton(root: Record<string, unknown>): ImportResult | null {
  if (!Array.isArray(root.entries)) return null
  const first = asRecord(root.entries[0])
  if (root.entries.length > 0 && (!first || !asRecord(first.content))) return null

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []

  for (const rawEntry of root.entries) {
    const entry = asRecord(rawEntry)
    const content = entry ? asRecord(entry.content) : null
    if (!entry || !content) continue
    const uri = asString(content.uri)
    if (!uri) continue
    try {
      const parsed = parseOtpAuthUri(uri)
      const note = asString(entry.note)
      if (note) parsed.note = note
      accounts.push(parsed)
    } catch (err) {
      warnings.push(`Proton entry "${asString(content.name)}": ${(err as Error).message}`)
    }
  }

  if (accounts.length === 0 && warnings.length === 0) return null
  return { format: "Proton Authenticator", accounts, warnings }
}

function decodeSignedByteSecret(arr: unknown[]): string | null {
  const bytes: number[] = []
  for (const val of arr) {
    if (typeof val !== "number" || !Number.isFinite(val)) return null
    bytes.push((Math.trunc(val) + 256) & 0xff)
  }
  if (bytes.length === 0) return null
  return encodeBase32(Buffer.from(bytes))
}

function tryImportFreeOtp(root: Record<string, unknown>): ImportResult | null {
  const tokens = Array.isArray(root.tokens) ? root.tokens : null
  if (!tokens) return null

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []

  for (const rawToken of tokens) {
    const tok = asRecord(rawToken)
    if (!tok) continue

    let secret = ""
    if (Array.isArray(tok.secret)) {
      secret = decodeSignedByteSecret(tok.secret) ?? ""
    } else if (typeof tok.secret === "string") {
      secret = normalizeBase32(tok.secret)
    }

    if (!isValidBase32(secret)) {
      warnings.push(`FreeOTP token "${asString(tok.label)}": invalid secret`)
      continue
    }

    const rawType = asString(tok.type).toLowerCase()
    const type: OtpType = rawType === "steam" ? "steam" : rawType === "hotp" ? "hotp" : "totp"

    accounts.push({
      issuer: asString(tok.issuerExt) || asString(tok.issuerInt) || asString(tok.label) || "Account",
      label: asString(tok.label),
      secret,
      type,
      algorithm: normalizeAlgorithm(asString(tok.algo) || "SHA1"),
      digits: type === "steam" ? 5 : asNumber(tok.digits, 6),
      period: asNumber(tok.period, 30),
      counter: asNumber(tok.counter, 0)
    })
  }

  return { format: "FreeOTP / FreeOTP+", accounts, warnings }
}

function tryImportArrayFormat(arr: unknown[]): ImportResult | null {
  if (arr.length === 0) return null
  const first = asRecord(arr[0])
  if (!first) return null

  // Detect Raivo OTP
  const isRaivo = "kind" in first && "timer" in first && "account" in first
  // Detect andOTP
  const isAndOtp = "secret" in first && ("label" in first || "issuer" in first) && ("algorithm" in first || "period" in first)

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []

  for (const item of arr) {
    const obj = asRecord(item)
    if (!obj) continue

    if (typeof obj.uri === "string" && obj.uri.startsWith("otpauth://")) {
      try {
        accounts.push(parseOtpAuthUri(obj.uri))
      } catch (err) {
        warnings.push((err as Error).message)
      }
      continue
    }

    let secret = ""
    if (Array.isArray(obj.secret)) {
      secret = decodeSignedByteSecret(obj.secret) ?? ""
    } else {
      secret = normalizeBase32(asString(obj.secret) || asString(obj.totp) || asString(obj.key))
    }

    if (!isValidBase32(secret)) continue

    const rawType = asString(obj.kind || obj.type).toLowerCase()
    const type: OtpType = rawType === "steam" ? "steam" : rawType === "hotp" ? "hotp" : "totp"
    const tags = Array.isArray(obj.tags) ? obj.tags.filter((t): t is string => typeof t === "string") : []

    accounts.push({
      issuer: asString(obj.issuer) || asString(obj.label) || asString(obj.account) || asString(obj.name) || "Account",
      label: asString(obj.label) || asString(obj.account) || asString(obj.username),
      secret,
      type,
      algorithm: normalizeAlgorithm(asString(obj.algorithm || obj.algo) || "SHA1"),
      digits: type === "steam" ? 5 : asNumber(obj.digits, 6),
      period: asNumber(obj.period ?? obj.timer, 30),
      counter: asNumber(obj.counter, 0),
      group: asString(obj.group) || tags[0] || undefined,
      note: asString(obj.note) || undefined,
      favorite: obj.favorite === true
    })
  }

  if (accounts.length === 0) return null
  return {
    format: isRaivo ? "Raivo OTP" : isAndOtp ? "andOTP" : "JSON Backup",
    accounts,
    warnings
  }
}

export function tryImportJson(text: string, password?: string): ImportResult | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(text.replace(/^\uFEFF/, ""))
  } catch {
    return null
  }

  if (Array.isArray(parsed)) {
    return tryImportArrayFormat(parsed)
  }

  const root = asRecord(parsed)
  if (!root) return null

  // Wox TOTP encrypted backup
  if (isEncryptedVaultEnvelope(root)) {
    if (!password) {
      return {
        format: "Wox TOTP Backup (Encrypted)",
        accounts: [],
        warnings: ["This backup is encrypted. Please provide its password."],
        requiresPassword: true
      }
    }
    const { data, key } = decryptVaultWithPassword(root, password)
    key.fill(0)
    return {
      format: "Wox TOTP Backup (Encrypted)",
      accounts: data.accounts,
      warnings: []
    }
  }

  // Wox TOTP plain backup
  if (root.format === "wox-totp-plain" && asRecord(root.data)?.accounts) {
    const accounts = (asRecord(root.data)?.accounts as OtpAccountInput[]) ?? []
    return { format: "Wox TOTP Backup", accounts, warnings: [] }
  }

  // Aegis encrypted
  const aegisEnc = tryDecryptAegis(root, password)
  if (aegisEnc) return aegisEnc

  // Aegis plain
  const aegisDb = asRecord(root.db)
  if (aegisDb && Array.isArray(aegisDb.entries)) {
    return parseAegisEntries(aegisDb)
  }

  // 2FAS encrypted
  const twoFasEnc = tryDecrypt2Fas(root, password)
  if (twoFasEnc) return twoFasEnc

  // 2FAS plain
  if (Array.isArray(root.services)) {
    return parse2FasServices(root.services, Array.isArray(root.groups) ? root.groups : [])
  }

  // Ente Auth encrypted JSON notice
  if (typeof root.encryptedData === "string" && asRecord(root.kdfParams)) {
    return {
      format: "Ente Auth (Encrypted)",
      accounts: [],
      warnings: ["Ente encrypted backups use Argon2id. Please export Ente Auth as plaintext (.txt) or decrypt it first with `ente auth decrypt`."]
    }
  }

  // FreeOTP / FreeOTP+
  const freeOtp = tryImportFreeOtp(root)
  if (freeOtp) return freeOtp

  // Bitwarden / Vaultwarden
  const bw = tryImportBitwarden(root)
  if (bw) return bw

  // Proton Authenticator
  const proton = tryImportProton(root)
  if (proton) return proton

  // Generic object containing entries/accounts array
  if (Array.isArray(root.accounts)) {
    return tryImportArrayFormat(root.accounts)
  }
  if (Array.isArray(root.entries)) {
    return tryImportArrayFormat(root.entries)
  }

  return null
}

export function tryDecryptAndOtpBinary(buffer: Buffer, password?: string): ImportResult | null {
  if (buffer.length < 32) return null
  if (!password) {
    return {
      format: "andOTP (Encrypted)",
      accounts: [],
      warnings: ["This looks like an encrypted andOTP backup (.json.aes). Please provide the backup password."],
      requiresPassword: true
    }
  }

  // Try modern andOTP PBKDF2 format: [iterations(4BE)][salt(12)][iv(12)][ciphertext+tag]
  const iterations = buffer.readUInt32BE(0)
  if (iterations >= 1000 && iterations <= 10_000_000 && buffer.length > 4 + 12 + 12 + 16) {
    const salt = buffer.subarray(4, 16)
    const iv = buffer.subarray(16, 28)
    const payload = buffer.subarray(28)
    const ciphertext = payload.subarray(0, payload.length - 16)
    const tag = payload.subarray(payload.length - 16)

    for (const digest of ["sha1", "sha256"] as const) {
      const key = pbkdf2Sync(password, salt, iterations, 32, digest)
      try {
        const decipher = createDecipheriv("aes-256-gcm", key, iv)
        decipher.setAuthTag(tag)
        const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8")
        const parsed = JSON.parse(plain)
        if (Array.isArray(parsed)) {
          const res = tryImportArrayFormat(parsed)
          if (res) {
            res.format = "andOTP (Encrypted)"
            return res
          }
        }
      } catch {
        // Try next digest
      } finally {
        key.fill(0)
      }
    }
  }

  throw new Error("Incorrect password or unsupported andOTP encrypted backup format.")
}
