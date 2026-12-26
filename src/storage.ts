import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import type { Context, PublicAPI } from "@wox-launcher/wox-plugin"
import {
  decryptVaultWithPassword,
  encryptVaultWithKey,
  encryptVaultWithPassword,
  isEncryptedVaultEnvelope
} from "./crypto"
import { accountDedupeKey, normalizeAccount } from "./otp"
import type {
  EncryptedVaultEnvelope,
  OtpAccount,
  OtpAccountInput,
  PlainVaultEnvelope,
  StoredVaultFile,
  VaultData
} from "./types"

const VAULT_FILENAME = "vault.json"
const BACKUP_FILENAME = "vault.bak.json"

function emptyVault(): VaultData {
  return { version: 1, accounts: [] }
}

function writeFileAtomic(filePath: string, content: string, rotateBackup = true): void {
  const dir = dirname(filePath)
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
  }
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`
  writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 })
  const backupPath = join(dir, BACKUP_FILENAME)
  if (rotateBackup && existsSync(filePath)) {
    try {
      copyFileSync(filePath, backupPath)
    } catch {
      // Best-effort backup rotation
    }
  }
  renameSync(tmpPath, filePath)
}

function removeFileIfExists(filePath: string): boolean {
  if (!existsSync(filePath)) return false
  unlinkSync(filePath)
  return true
}

export class VaultManager {
  private dataDir = ""
  private vaultPath = ""
  private accounts: OtpAccount[] = []
  private encrypted = false
  private locked = false
  private loaded = false
  private derivedKey: Buffer | null = null
  private kdfParams: EncryptedVaultEnvelope["kdf"] | null = null
  private rawEncryptedEnvelope: EncryptedVaultEnvelope | null = null
  private lastActivityAt = Date.now()

  async init(api: PublicAPI, ctx: Context, fallbackDir?: string): Promise<void> {
    let resolvedDir = ""
    try {
      const result = await api.GetDataFolder(ctx, {})
      if (result.Success && result.Path) {
        resolvedDir = result.Path
      }
    } catch {
      // Fall back below for older Wox hosts
    }

    if (!resolvedDir) {
      resolvedDir = fallbackDir || join(homedir(), ".wox", "totp-auth-data")
    }

    this.dataDir = resolvedDir
    this.vaultPath = join(this.dataDir, VAULT_FILENAME)
    if (!existsSync(this.dataDir)) {
      mkdirSync(this.dataDir, { recursive: true, mode: 0o700 })
    }
    this.loadFromDisk()
  }

  initForTesting(dir: string): void {
    this.dataDir = dir
    this.vaultPath = join(dir, VAULT_FILENAME)
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true, mode: 0o700 })
    }
    this.loadFromDisk()
  }

  getDataDir(): string {
    return this.dataDir
  }

  getVaultPath(): string {
    return this.vaultPath
  }

  isEncrypted(): boolean {
    return this.encrypted
  }

  isLocked(): boolean {
    return this.encrypted && this.locked
  }

  touch(): void {
    this.lastActivityAt = Date.now()
  }

  maybeAutoLock(autoLockMinutes: number): boolean {
    if (!this.encrypted || this.locked || autoLockMinutes <= 0) return false
    const elapsedMs = Date.now() - this.lastActivityAt
    if (elapsedMs >= autoLockMinutes * 60 * 1000) {
      this.lock()
      return true
    }
    return false
  }

  private loadFromDisk(): void {
    this.loaded = true
    if (!existsSync(this.vaultPath)) {
      this.encrypted = false
      this.locked = false
      this.accounts = []
      return
    }

    const raw = readFileSync(this.vaultPath, "utf8")
    if (!raw.trim()) {
      this.encrypted = false
      this.locked = false
      this.accounts = []
      return
    }

    const parsed = JSON.parse(raw) as StoredVaultFile
    if (isEncryptedVaultEnvelope(parsed)) {
      this.encrypted = true
      this.locked = true
      this.rawEncryptedEnvelope = parsed
      this.kdfParams = parsed.kdf
      this.accounts = []
      this.clearKey()
      return
    }

    const plain = parsed as Partial<PlainVaultEnvelope> & { accounts?: OtpAccount[] }
    const list = plain.data?.accounts ?? plain.accounts ?? []
    this.encrypted = false
    this.locked = false
    this.accounts = Array.isArray(list) ? list : []
  }

  private clearKey(): void {
    if (this.derivedKey) {
      this.derivedKey.fill(0)
      this.derivedKey = null
    }
  }

  unlock(password: string): void {
    if (!this.encrypted) return
    if (!this.rawEncryptedEnvelope) {
      this.loadFromDisk()
    }
    if (!this.rawEncryptedEnvelope) {
      throw new Error("Encrypted vault file is missing.")
    }
    const { data, key } = decryptVaultWithPassword(this.rawEncryptedEnvelope, password)
    this.clearKey()
    this.derivedKey = key
    this.kdfParams = this.rawEncryptedEnvelope.kdf
    this.accounts = data.accounts
    this.locked = false
    this.touch()
  }

  lock(): void {
    if (!this.encrypted) return
    this.clearKey()
    this.accounts = []
    this.locked = true
  }

  dispose(): void {
    this.clearKey()
    if (this.encrypted) {
      this.accounts = []
      this.locked = true
    }
  }

  setMasterPassword(newPassword: string): void {
    if (!newPassword || newPassword.length < 4) {
      throw new Error("Master password must be at least 4 characters.")
    }
    if (this.isLocked()) {
      throw new Error("Unlock the vault before changing the master password.")
    }
    const wasEncrypted = this.encrypted
    const data: VaultData = { version: 1, accounts: this.accounts }
    const { envelope, key, kdf } = encryptVaultWithPassword(data, newPassword)
    const serialized = JSON.stringify(envelope, null, 2)
    // Never rotate a plaintext vault into vault.bak.json when enabling encryption!
    writeFileAtomic(this.vaultPath, serialized, wasEncrypted)
    if (!wasEncrypted) {
      try {
        removeFileIfExists(join(this.dataDir, BACKUP_FILENAME))
      } catch {
        // Best-effort removal of any prior plaintext backup
      }
    }
    this.clearKey()
    this.encrypted = true
    this.locked = false
    this.derivedKey = key
    this.kdfParams = kdf
    this.rawEncryptedEnvelope = envelope
    this.touch()
  }

  changeMasterPassword(currentPassword: string, newPassword: string): void {
    if (!this.encrypted) {
      this.setMasterPassword(newPassword)
      return
    }
    if (!newPassword || newPassword.length < 4) {
      throw new Error("New master password must be at least 4 characters.")
    }
    // Verify current password first
    if (!this.rawEncryptedEnvelope) {
      throw new Error("Encrypted vault envelope not loaded.")
    }
    const verified = decryptVaultWithPassword(this.rawEncryptedEnvelope, currentPassword)
    verified.key.fill(0)
    this.accounts = verified.data.accounts
    this.locked = false
    this.setMasterPassword(newPassword)
  }

  removeMasterPassword(currentPassword: string): void {
    if (!this.encrypted) return
    if (!this.rawEncryptedEnvelope) {
      throw new Error("Encrypted vault envelope not loaded.")
    }
    const verified = decryptVaultWithPassword(this.rawEncryptedEnvelope, currentPassword)
    verified.key.fill(0)
    this.clearKey()
    this.accounts = verified.data.accounts
    this.encrypted = false
    this.locked = false
    this.kdfParams = null
    this.rawEncryptedEnvelope = null
    this.save()
  }

  private save(): void {
    if (!this.loaded) {
      throw new Error("Vault has not been initialized.")
    }
    if (this.isLocked()) {
      throw new Error("Cannot modify a locked vault.")
    }
    const data: VaultData = { version: 1, accounts: this.accounts }
    if (this.encrypted) {
      if (!this.derivedKey || !this.kdfParams) {
        throw new Error("Encryption key is unavailable.")
      }
      const envelope = encryptVaultWithKey(data, this.derivedKey, this.kdfParams)
      writeFileAtomic(this.vaultPath, JSON.stringify(envelope, null, 2))
      this.rawEncryptedEnvelope = envelope
    } else {
      const envelope: PlainVaultEnvelope = {
        format: "wox-totp-plain",
        version: 1,
        data: data ?? emptyVault()
      }
      writeFileAtomic(this.vaultPath, JSON.stringify(envelope, null, 2))
    }
    this.touch()
  }

  listAccounts(): OtpAccount[] {
    if (this.isLocked()) return []
    return [...this.accounts]
  }

  getAccount(id: string): OtpAccount | undefined {
    if (this.isLocked()) return undefined
    return this.accounts.find((a) => a.id === id)
  }

  listGroups(): string[] {
    if (this.isLocked()) return []
    const set = new Set<string>()
    for (const acc of this.accounts) {
      if (acc.group) set.add(acc.group)
    }
    return [...set].sort((a, b) => a.localeCompare(b))
  }

  addAccount(input: OtpAccountInput): OtpAccount {
    const account = normalizeAccount(input)
    this.accounts.push(account)
    this.save()
    return account
  }

  updateAccount(id: string, patch: Partial<OtpAccountInput>): OtpAccount {
    const idx = this.accounts.findIndex((a) => a.id === id)
    if (idx === -1) {
      throw new Error("Account not found.")
    }
    const current = this.accounts[idx]
    const updated = normalizeAccount(
      {
        issuer: patch.issuer ?? current.issuer,
        label: patch.label ?? current.label,
        secret: patch.secret ?? current.secret,
        type: patch.type ?? current.type,
        algorithm: patch.algorithm ?? current.algorithm,
        digits: patch.digits ?? current.digits,
        period: patch.period ?? current.period,
        counter: patch.counter ?? current.counter,
        group: patch.group !== undefined ? patch.group : current.group,
        note: patch.note !== undefined ? patch.note : current.note,
        favorite: patch.favorite !== undefined ? patch.favorite : current.favorite
      },
      current
    )
    this.accounts[idx] = updated
    this.save()
    return updated
  }

  deleteAccount(id: string): boolean {
    const idx = this.accounts.findIndex((a) => a.id === id)
    if (idx === -1) return false
    this.accounts.splice(idx, 1)
    this.save()
    return true
  }

  deleteAllAccounts(): number {
    if (this.isLocked()) {
      throw new Error("Unlock the vault before deleting accounts.")
    }
    const count = this.accounts.length
    if (count === 0) return 0
    this.accounts = []
    this.save()
    return count
  }

  /**
   * Completely resets the vault, deleting all accounts, the master password,
   * vault.json, vault.bak.json, and any leftover temp files.
   * Intentionally works even when locked (forgotten master password recovery).
   */
  resetVault(): { removedVault: boolean; removedBackup: boolean; errors: string[] } {
    this.clearKey()
    this.accounts = []
    this.encrypted = false
    this.locked = false
    this.kdfParams = null
    this.rawEncryptedEnvelope = null

    let removedVault = false
    let removedBackup = false
    const errors: string[] = []

    if (this.dataDir && existsSync(this.dataDir)) {
      try {
        removedVault = removeFileIfExists(this.vaultPath)
      } catch (err) {
        errors.push(`vault.json: ${(err as Error).message}`)
      }
      try {
        removedBackup = removeFileIfExists(join(this.dataDir, BACKUP_FILENAME))
      } catch (err) {
        errors.push(`vault.bak.json: ${(err as Error).message}`)
      }
      try {
        for (const name of readdirSync(this.dataDir)) {
          if (name.startsWith(`${VAULT_FILENAME}.tmp.`)) {
            removeFileIfExists(join(this.dataDir, name))
          }
        }
      } catch {
        // Best-effort temp cleanup
      }
    }

    if (errors.length > 0) {
      throw new Error(`Could not remove vault files: ${errors.join("; ")}`)
    }

    this.touch()
    return { removedVault, removedBackup, errors }
  }

  toggleFavorite(id: string): OtpAccount {
    const acc = this.getAccount(id)
    if (!acc) throw new Error("Account not found.")
    return this.updateAccount(id, { favorite: !acc.favorite })
  }

  recordUsage(id: string): void {
    const acc = this.accounts.find((a) => a.id === id)
    if (!acc) return
    acc.usageCount = (acc.usageCount ?? 0) + 1
    acc.lastUsedAt = Date.now()
    this.save()
  }

  incrementHotpCounter(id: string): OtpAccount {
    const acc = this.accounts.find((a) => a.id === id)
    if (!acc) throw new Error("Account not found.")
    acc.counter = (acc.counter ?? 0) + 1
    acc.updatedAt = Date.now()
    this.save()
    return acc
  }

  importAccounts(inputs: OtpAccountInput[], skipDuplicates = true): { added: number; skipped: number; failed: number } {
    if (this.isLocked()) {
      throw new Error("Unlock the vault before importing accounts.")
    }
    const existingKeys = new Set(this.accounts.map((a) => accountDedupeKey(a)))
    let added = 0
    let skipped = 0
    let failed = 0

    for (const input of inputs) {
      try {
        const normalized = normalizeAccount(input)
        const key = accountDedupeKey(normalized)
        if (skipDuplicates && existingKeys.has(key)) {
          skipped++
          continue
        }
        existingKeys.add(key)
        this.accounts.push(normalized)
        added++
      } catch {
        failed++
      }
    }

    if (added > 0) {
      this.save()
    }
    return { added, skipped, failed }
  }
}
