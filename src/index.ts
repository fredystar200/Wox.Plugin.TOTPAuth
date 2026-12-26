import { existsSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import type {
  Context,
  Plugin,
  PluginInitParams,
  PluginSettingDefinitionItem,
  PluginSettingValidatorNotEmpty,
  PluginSettingValueCheckBox,
  PluginSettingValueFilePath,
  PluginSettingValueLabel,
  PluginSettingValueSelect,
  PluginSettingValueTextBox,
  PublicAPI,
  Query,
  QueryRefinement,
  QueryResponse,
  Result,
  ResultAction,
  ResultTail
} from "@wox-launcher/wox-plugin"
import { exportAccounts, exportExtension, writeExportFile, type ExportFormat } from "./exporter"
import { ACTION_ICONS, getIssuerIcon } from "./icons"
import { importFromFile, importFromText } from "./importers"
import { formatOtpCode, buildOtpAuthUri, generateOtp, normalizeAccount, parseOtpAuthUri } from "./otp"
import {
  buildAccountPreview,
  buildExportPreview,
  buildImportPreview,
  buildQrPreview,
  buildSecurityPreview
} from "./preview"
import { decodeQrFromPngFile, generateQrPngDataUrl, generateQrSvg } from "./qr"
import { VaultManager } from "./storage"
import { DEFAULT_SETTINGS, type DefaultActionMode, type OtpAccount, type OtpAlgorithm, type OtpType, type PluginSettings } from "./types"

function formText(key: string, label: string, defaultValue = "", tooltip = "", required = false, maxLines = 1): PluginSettingDefinitionItem {
  const value: PluginSettingValueTextBox = {
    Key: key,
    Label: label,
    Suffix: "",
    DefaultValue: defaultValue,
    Tooltip: tooltip,
    MaxLines: maxLines,
    Validators: required ? [{ Type: "not_empty", Value: {} as PluginSettingValidatorNotEmpty }] : []
  }
  return { Type: "textbox", Value: value, DisabledInPlatforms: [], IsPlatformSpecific: false }
}

function formPassword(key: string, label: string, tooltip = "", required = false): PluginSettingDefinitionItem {
  const value: PluginSettingValueTextBox = {
    Key: key,
    Label: label,
    Suffix: "",
    DefaultValue: "",
    Tooltip: tooltip,
    MaxLines: 1,
    Validators: required ? [{ Type: "not_empty", Value: {} as PluginSettingValidatorNotEmpty }] : []
  }
  return { Type: "password", Value: value, DisabledInPlatforms: [], IsPlatformSpecific: false }
}

function formFile(key: string, label: string, extensions: string[], tooltip = ""): PluginSettingDefinitionItem {
  const value: PluginSettingValueFilePath = {
    Key: key,
    Label: label,
    DefaultValue: "",
    Tooltip: tooltip,
    Extensions: extensions,
    Validators: [{ Type: "not_empty", Value: {} as PluginSettingValidatorNotEmpty }]
  }
  return { Type: "filePath", Value: value, DisabledInPlatforms: [], IsPlatformSpecific: false }
}

function formSelect(
  key: string,
  label: string,
  defaultValue: string,
  options: { Label: string; Value: string }[],
  tooltip = ""
): PluginSettingDefinitionItem {
  const value: PluginSettingValueSelect = {
    Key: key,
    Label: label,
    Suffix: "",
    DefaultValue: defaultValue,
    Tooltip: tooltip,
    Options: options,
    Validators: []
  }
  return { Type: "select", Value: value, DisabledInPlatforms: [], IsPlatformSpecific: false }
}

function formCheckbox(key: string, label: string, defaultValue = false, tooltip = ""): PluginSettingDefinitionItem {
  const value: PluginSettingValueCheckBox = {
    Key: key,
    Label: label,
    DefaultValue: defaultValue ? "true" : "false",
    Tooltip: tooltip
  }
  return { Type: "checkbox", Value: value, DisabledInPlatforms: [], IsPlatformSpecific: false }
}

function formLabel(content: string, tooltip = ""): PluginSettingDefinitionItem {
  const value: PluginSettingValueLabel = { Content: content, Tooltip: tooltip }
  return { Type: "label", Value: value, DisabledInPlatforms: [], IsPlatformSpecific: false }
}

function parseBool(raw: string, fallback: boolean): boolean {
  if (!raw) return fallback
  const lower = raw.trim().toLowerCase()
  if (lower === "true" || lower === "1" || lower === "yes") return true
  if (lower === "false" || lower === "0" || lower === "no") return false
  return fallback
}

function parseIntSetting(raw: string, fallback: number, min = 0, max = 3600): number {
  const n = Number.parseInt(raw, 10)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, n))
}

function matchesQuery(account: OtpAccount, search: string): { matched: boolean; score: number } {
  const q = search.trim().toLowerCase()
  if (!q) {
    const favBoost = account.favorite ? 1000 : 0
    const usageBoost = Math.min(account.usageCount ?? 0, 500)
    return { matched: true, score: favBoost + usageBoost + 10 }
  }

  const issuer = account.issuer.toLowerCase()
  const label = account.label.toLowerCase()
  const group = (account.group ?? "").toLowerCase()
  const note = (account.note ?? "").toLowerCase()
  const type = account.type.toLowerCase()

  const tokens = q.split(/\s+/).filter(Boolean)
  const hay = `${issuer} ${label} ${group} ${note} ${type}`
  if (!tokens.every((tok) => hay.includes(tok))) {
    // Subsequence fuzzy fallback on issuer+label
    const target = `${issuer} ${label}`
    let ti = 0
    for (let qi = 0; qi < q.length; qi++) {
      const idx = target.indexOf(q[qi], ti)
      if (idx === -1) return { matched: false, score: 0 }
      ti = idx + 1
    }
    return { matched: true, score: 20 + (account.favorite ? 30 : 0) }
  }

  let score = 50
  if (issuer === q) score += 200
  else if (issuer.startsWith(q)) score += 120
  else if (issuer.includes(q)) score += 80
  if (label.startsWith(q)) score += 60
  else if (label.includes(q)) score += 40
  if (group.includes(q)) score += 30
  if (account.favorite) score += 50
  score += Math.min(account.usageCount ?? 0, 50)
  return { matched: true, score }
}

interface TrackedLiveResult {
  resultId: string
  accountId: string
  lastCode: string
  lastRemaining: number
  qrMode: boolean
  revealed: boolean
}

class TotpAuthPlugin implements Plugin {
  private api!: PublicAPI
  private vault = new VaultManager()
  private settings: PluginSettings = { ...DEFAULT_SETTINGS }
  private liveTimer: ReturnType<typeof setInterval> | null = null
  private liveCtx: Context | null = null
  private trackedResults = new Map<string, TrackedLiveResult>()
  private clipboardTimer: ReturnType<typeof setTimeout> | null = null
  private lastClipboardRevision = ""
  private inPluginQuery = false
  private revealedIds = new Set<string>()
  private qrPreviewIds = new Set<string>()
  private resetArmed = false
  private deleteAllArmed = false

  async init(ctx: Context, initParams: PluginInitParams): Promise<void> {
    this.api = initParams.API
    await this.vault.init(this.api, ctx)
    await this.loadSettings(ctx)

    await this.api.OnSettingChanged(ctx, async (cbCtx, key, value) => {
      this.applySetting(key, value)
      if (key === "privacyMode" && this.settings.privacyMode) {
        this.revealedIds.clear()
      }
      await this.api.Log(cbCtx, "Info", `TOTP setting updated: ${key}`)
    })

    await this.api.OnEnterPluginQuery(ctx, async (cbCtx) => {
      this.inPluginQuery = true
      this.liveCtx = cbCtx
      this.startLiveTimer()
    })

    await this.api.OnLeavePluginQuery(ctx, async () => {
      this.inPluginQuery = false
      this.stopLiveTimer()
      this.trackedResults.clear()
      this.qrPreviewIds.clear()
      this.revealedIds.clear()
      this.resetArmed = false
      this.deleteAllArmed = false
    })

    await this.api.OnUnload(ctx, async () => {
      this.stopLiveTimer()
      if (this.clipboardTimer) {
        clearTimeout(this.clipboardTimer)
        this.clipboardTimer = null
      }
      this.trackedResults.clear()
      this.vault.dispose()
    })

    await this.api.Log(ctx, "Info", `TOTP Authenticator initialized (${this.vault.isEncrypted() ? "encrypted" : "plain"} vault).`)
  }

  private async loadSettings(ctx: Context): Promise<void> {
    const keys: (keyof PluginSettings)[] = [
      "defaultAction",
      "groupCodeDigits",
      "clipboardClearSeconds",
      "showNextCode",
      "privacyMode",
      "autoLockMinutes",
      "copyWithoutSpaces",
      "advanceHotpOnCopy",
      "previewMode"
    ]
    for (const key of keys) {
      try {
        const val = await this.api.GetSetting(ctx, key)
        if (val !== "") {
          this.applySetting(key, val)
        }
      } catch {
        // Keep default
      }
    }
  }

  private applySetting(key: string, value: string): void {
    switch (key) {
      case "defaultAction":
        if (value === "copy" || value === "paste" || value === "copy_and_paste") {
          this.settings.defaultAction = value as DefaultActionMode
        }
        break
      case "groupCodeDigits":
        this.settings.groupCodeDigits = parseBool(value, DEFAULT_SETTINGS.groupCodeDigits)
        break
      case "clipboardClearSeconds":
        this.settings.clipboardClearSeconds = parseIntSetting(value, DEFAULT_SETTINGS.clipboardClearSeconds, 0, 300)
        break
      case "showNextCode":
        this.settings.showNextCode = parseBool(value, DEFAULT_SETTINGS.showNextCode)
        break
      case "privacyMode":
        this.settings.privacyMode = parseBool(value, DEFAULT_SETTINGS.privacyMode)
        break
      case "autoLockMinutes":
        this.settings.autoLockMinutes = parseIntSetting(value, DEFAULT_SETTINGS.autoLockMinutes, 0, 1440)
        break
      case "copyWithoutSpaces":
        this.settings.copyWithoutSpaces = parseBool(value, DEFAULT_SETTINGS.copyWithoutSpaces)
        break
      case "advanceHotpOnCopy":
        this.settings.advanceHotpOnCopy = parseBool(value, DEFAULT_SETTINGS.advanceHotpOnCopy)
        break
      case "previewMode":
        this.settings.previewMode = value === "compact" ? "compact" : "card"
        break
    }
  }

  private startLiveTimer(): void {
    if (this.liveTimer) return
    this.liveTimer = setInterval(() => {
      void this.tickLiveUpdates()
    }, 1000)
  }

  private stopLiveTimer(): void {
    if (this.liveTimer) {
      clearInterval(this.liveTimer)
      this.liveTimer = null
    }
  }

  private async tickLiveUpdates(): Promise<void> {
    if (!this.inPluginQuery || !this.liveCtx || this.trackedResults.size === 0) return

    if (this.vault.maybeAutoLock(this.settings.autoLockMinutes)) {
      this.trackedResults.clear()
      await this.api.RefreshQuery(this.liveCtx, { PreserveSelectedIndex: false })
      return
    }

    if (this.vault.isLocked()) {
      this.trackedResults.clear()
      return
    }

    const now = Date.now()
    const entries = [...this.trackedResults.values()]

    for (const tracked of entries) {
      const account = this.vault.getAccount(tracked.accountId)
      if (!account) {
        this.trackedResults.delete(tracked.resultId)
        continue
      }
      if (account.type === "hotp") continue

      const otp = generateOtp(account, now)
      if (otp.code === tracked.lastCode && otp.remainingSeconds === tracked.lastRemaining) {
        continue
      }

      tracked.lastCode = otp.code
      tracked.lastRemaining = otp.remainingSeconds
      const isRevealed = this.revealedIds.has(account.id)
      const isQr = this.qrPreviewIds.has(account.id)
      const tails = this.buildAccountTails(account, otp, isRevealed)
      const preview = isQr ? undefined : buildAccountPreview(account, otp, this.settings, { revealCode: isRevealed })

      try {
        const ok = await this.api.UpdateResult(this.liveCtx, {
          Id: tracked.resultId,
          Tails: tails,
          ...(preview ? { Preview: preview } : {})
        })
        if (!ok) {
          this.trackedResults.delete(tracked.resultId)
        }
      } catch {
        this.trackedResults.delete(tracked.resultId)
      }
    }
  }

  private async toast(ctx: Context, message: string, title = "TOTP Authenticator"): Promise<void> {
    try {
      await this.api.ShowToastMsg(ctx, { Title: title, Message: message })
    } catch {
      await this.api.Notify(ctx, message)
    }
  }

  private async copyCodeWithAutoClear(ctx: Context, code: string, label: string): Promise<void> {
    const textToCopy = this.settings.copyWithoutSpaces ? code : formatOtpCode(code, true, false)
    await this.api.Copy(ctx, { type: "text", text: textToCopy })

    let clearNote = ""
    if (this.settings.clipboardClearSeconds > 0) {
      try {
        const rev = await this.api.GetClipboardRevision(ctx, {})
        if (rev.Success && rev.Supported && rev.Revision) {
          this.lastClipboardRevision = rev.Revision
          clearNote = ` (auto-clears in ${this.settings.clipboardClearSeconds}s)`
          if (this.clipboardTimer) clearTimeout(this.clipboardTimer)
          const expectedRev = rev.Revision
          const savedCtx = ctx
          this.clipboardTimer = setTimeout(async () => {
            try {
              if (this.lastClipboardRevision !== expectedRev) return
              await this.api.CopyIfUnchanged(savedCtx, {
                ExpectedRevision: expectedRev,
                Content: { type: "text", text: "" }
              })
            } catch {
              // Ignore clipboard clear failure if app exited
            }
          }, this.settings.clipboardClearSeconds * 1000)
        }
      } catch {
        // Older Wox host without revision API
      }
    }

    await this.toast(ctx, `Copied ${label}: ${formatOtpCode(code, true, false)}${clearNote}`)
  }

  private async deliverOtp(ctx: Context, account: OtpAccount, mode: DefaultActionMode, useNext = false): Promise<void> {
    const otp = generateOtp(account)
    const code = useNext && otp.nextCode ? otp.nextCode : otp.code

    if (mode === "copy" || mode === "copy_and_paste") {
      await this.copyCodeWithAutoClear(ctx, code, account.issuer)
    }

    if ((mode === "paste" || mode === "copy_and_paste") && this.api.Paste) {
      const textToPaste = this.settings.copyWithoutSpaces ? code : formatOtpCode(code, true, false)
      const res = await this.api.Paste(ctx, { type: "text", text: textToPaste })
      if (!res.Success) {
        await this.copyCodeWithAutoClear(ctx, code, account.issuer)
        await this.toast(ctx, `Auto-paste unavailable; copied ${account.issuer} code instead.`)
      } else if (mode === "paste") {
        await this.toast(ctx, `Pasted ${account.issuer} code`)
      }
    } else if (mode === "paste") {
      await this.copyCodeWithAutoClear(ctx, code, account.issuer)
    }

    this.vault.recordUsage(account.id)
    if (account.type === "hotp" && this.settings.advanceHotpOnCopy) {
      this.vault.incrementHotpCounter(account.id)
    }
  }

  private buildAccountTails(account: OtpAccount, otp: ReturnType<typeof generateOtp>, revealed: boolean): ResultTail[] {
    const hideCode = this.settings.privacyMode && !revealed
    const formatted = formatOtpCode(otp.code, this.settings.groupCodeDigits, hideCode)
    const tails: ResultTail[] = []

    if (account.type === "hotp") {
      tails.push({ Type: "text", Text: formatted, TextCategory: "default", Tooltip: "HOTP code" })
      tails.push({ Type: "text", Text: `#${otp.counter}`, TextCategory: "default", Tooltip: "HOTP counter" })
      return tails
    }

    const cat = otp.remainingSeconds <= 5 ? "danger" : otp.remainingSeconds <= 10 ? "warning" : "success"
    tails.push({ Type: "text", Text: formatted, TextCategory: hideCode ? "default" : cat, Tooltip: `${account.issuer} code` })
    tails.push({ Type: "text", Text: `${otp.remainingSeconds}s`, TextCategory: cat, Tooltip: `${otp.remainingSeconds}s remaining` })
    return tails
  }

  private buildAccountResult(account: OtpAccount, score: number): Result {
    const resultId = `totp-acc-${account.id}`
    const otp = generateOtp(account)
    const revealed = this.revealedIds.has(account.id)
    const defaultMode = this.settings.defaultAction

    this.trackedResults.set(resultId, {
      resultId,
      accountId: account.id,
      lastCode: otp.code,
      lastRemaining: otp.remainingSeconds,
      qrMode: this.qrPreviewIds.has(account.id),
      revealed
    })

    const subParts: string[] = []
    if (account.label) subParts.push(account.label)
    if (account.group) subParts.push(`[${account.group}]`)
    if (account.type === "steam") subParts.push("Steam Guard")
    else if (account.type === "hotp") subParts.push(`HOTP #${otp.counter}`)

    const secondaryAction: ResultAction =
      defaultMode === "paste"
        ? {
            Id: "copy",
            Name: "Copy Code",
            Icon: ACTION_ICONS.copy,
            Hotkey: "Ctrl+Enter",
            ShowInToolbar: true,
            Action: async (ctx) => {
              await this.deliverOtp(ctx, account, "copy")
            }
          }
        : {
            Id: "paste",
            Name: "Paste into Active Window",
            Icon: ACTION_ICONS.paste,
            Hotkey: "Ctrl+Enter",
            ShowInToolbar: true,
            Action: async (ctx) => {
              await this.deliverOtp(ctx, account, "paste")
            }
          }

    const actions: ResultAction[] = [
      {
        Id: "default",
        Name:
          defaultMode === "paste"
            ? "Paste Code"
            : defaultMode === "copy_and_paste"
              ? "Copy & Paste Code"
              : "Copy Code",
        Icon: defaultMode === "paste" ? ACTION_ICONS.paste : ACTION_ICONS.copy,
        IsDefault: true,
        Action: async (ctx) => {
          await this.deliverOtp(ctx, account, defaultMode)
        }
      },
      secondaryAction,
      ...(this.settings.privacyMode
        ? [
            {
              Id: "reveal",
              Name: revealed ? "Hide Code" : "Reveal Code",
              Icon: ACTION_ICONS.key,
              Hotkey: "Ctrl+Shift+R",
              PreventHideAfterAction: true,
              Action: async (ctx) => {
                if (this.revealedIds.has(account.id)) {
                  this.revealedIds.delete(account.id)
                } else {
                  this.revealedIds.add(account.id)
                }
                await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: resultId })
              }
            } satisfies ResultAction
          ]
        : []),
      {
        Id: "next",
        Name: account.type === "hotp" ? "Copy Next & Increment Counter" : "Copy Next Code",
        Icon: ACTION_ICONS.next,
        Hotkey: "Ctrl+N",
        PreventHideAfterAction: account.type === "hotp",
        Action: async (ctx) => {
          if (account.type === "hotp") {
            const updated = this.vault.incrementHotpCounter(account.id)
            const nextOtp = generateOtp(updated)
            await this.copyCodeWithAutoClear(ctx, nextOtp.code, `${updated.issuer} (#${updated.counter})`)
            await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: resultId })
          } else {
            await this.deliverOtp(ctx, account, "copy", true)
          }
        }
      },
      {
        Id: "qr",
        Name: this.qrPreviewIds.has(account.id) ? "Show Live Code Preview" : "Show QR Code (Export)",
        Icon: ACTION_ICONS.qr,
        Hotkey: "Ctrl+Shift+Q",
        PreventHideAfterAction: true,
        Action: async (ctx) => {
          if (this.qrPreviewIds.has(account.id)) {
            this.qrPreviewIds.delete(account.id)
            const freshOtp = generateOtp(account)
            await this.api.UpdateResult(ctx, {
              Id: resultId,
              Preview: buildAccountPreview(account, freshOtp, this.settings, { revealCode: this.revealedIds.has(account.id) })
            })
          } else {
            this.qrPreviewIds.add(account.id)
            const uri = buildOtpAuthUri(account)
            const svg = await generateQrSvg(uri)
            await this.api.UpdateResult(ctx, {
              Id: resultId,
              Preview: buildQrPreview(account, svg)
            })
          }
        }
      },
      {
        Id: "copy-qr",
        Name: "Copy QR Code Image",
        Icon: ACTION_ICONS.qr,
        PreventHideAfterAction: true,
        Action: async (ctx) => {
          const uri = buildOtpAuthUri(account)
          const pngDataUrl = await generateQrPngDataUrl(uri)
          await this.api.Copy(ctx, {
            type: "image",
            text: "",
            woxImage: { ImageType: "base64", ImageData: pngDataUrl }
          })
          await this.toast(ctx, `Copied QR image for ${account.issuer}`)
        }
      },
      {
        Id: "copy-uri",
        Name: "Copy otpauth:// URI",
        Icon: ACTION_ICONS.key,
        Hotkey: "Ctrl+Shift+U",
        Action: async (ctx) => {
          const uri = buildOtpAuthUri(account)
          await this.api.Copy(ctx, { type: "text", text: uri })
          await this.toast(ctx, `Copied otpauth:// URI for ${account.issuer} - keep it private!`)
        }
      },
      {
        Id: "copy-secret",
        Name: "Copy Raw Secret Key",
        Icon: ACTION_ICONS.key,
        Hotkey: "Ctrl+Shift+S",
        Action: async (ctx) => {
          await this.api.Copy(ctx, { type: "text", text: account.secret })
          await this.toast(ctx, `Copied secret key for ${account.issuer} - keep it private!`)
        }
      },
      {
        Id: "favorite",
        Name: account.favorite ? "Unpin from Top" : "Pin to Top (Favorite)",
        Icon: ACTION_ICONS.star,
        Hotkey: "Ctrl+Shift+F",
        PreventHideAfterAction: true,
        Action: async (ctx) => {
          const updated = this.vault.toggleFavorite(account.id)
          await this.toast(ctx, updated.favorite ? `Pinned ${account.issuer}` : `Unpinned ${account.issuer}`)
          await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: resultId })
        }
      },
      {
        Id: "edit",
        Type: "form",
        Name: "Edit Account",
        Icon: ACTION_ICONS.edit,
        Hotkey: "Ctrl+Shift+E",
        PreventHideAfterAction: true,
        Form: [
          formText("issuer", "Issuer / Service", account.issuer, "e.g. GitHub, Google, AWS", true),
          formText("label", "Account / Email", account.label, "e.g. alice@example.com"),
          formText("group", "Group / Folder", account.group ?? "", "Optional folder name (e.g. Work, Personal)"),
          formText("note", "Note", account.note ?? "", "Optional note or recovery hint", false, 2),
          formSelect("type", "Type", account.type, [
            { Label: "TOTP (Time-based)", Value: "totp" },
            { Label: "HOTP (Counter-based)", Value: "hotp" },
            { Label: "Steam Guard (5 chars)", Value: "steam" }
          ]),
          formSelect("algorithm", "Algorithm", account.algorithm, [
            { Label: "SHA1 (Standard)", Value: "SHA1" },
            { Label: "SHA256", Value: "SHA256" },
            { Label: "SHA512", Value: "SHA512" }
          ]),
          formText("digits", "Digits", String(account.digits), "6 or 8 (Steam always uses 5)"),
          formText("period", "Period (seconds)", String(account.period), "Usually 30"),
          formText("counter", "HOTP Counter", String(account.counter), "Used only for HOTP"),
          formText("secret", "Secret Key (Base32)", "", "Leave blank to keep existing secret")
        ],
        OnSubmit: async (ctx, formCtx) => {
          try {
            const v = formCtx.Values
            this.vault.updateAccount(account.id, {
              issuer: v.issuer,
              label: v.label,
              group: v.group,
              note: v.note,
              type: (v.type as OtpType) || account.type,
              algorithm: (v.algorithm as OtpAlgorithm) || account.algorithm,
              digits: Number.parseInt(v.digits, 10) || account.digits,
              period: Number.parseInt(v.period, 10) || account.period,
              counter: Number.parseInt(v.counter, 10) || 0,
              ...(v.secret?.trim() ? { secret: v.secret.trim() } : {})
            })
            await this.toast(ctx, `Updated ${v.issuer || account.issuer}`)
            await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: resultId })
          } catch (err) {
            await this.toast(ctx, `Failed to update: ${(err as Error).message}`, "Error")
          }
        }
      },
      {
        Id: "delete",
        Type: "form",
        Name: "Delete Account",
        Icon: ACTION_ICONS.trash,
        Hotkey: "Ctrl+Shift+D",
        PreventHideAfterAction: true,
        Form: [
          formLabel(`Delete "${account.issuer}${account.label ? ` (${account.label})` : ""}" permanently?`),
          formCheckbox("confirm", "Yes, delete this account (cannot be undone)", false)
        ],
        OnSubmit: async (ctx, formCtx) => {
          if (!parseBool(formCtx.Values.confirm, false)) {
            await this.toast(ctx, "Deletion cancelled.")
            return
          }
          this.vault.deleteAccount(account.id)
          this.trackedResults.delete(resultId)
          await this.toast(ctx, `Deleted ${account.issuer}`)
          await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
        }
      }
    ]

    return {
      Id: resultId,
      IdentityKey: `totp:${account.id}`,
      Title: account.issuer,
      SubTitle: subParts.join(" · ") || account.type.toUpperCase(),
      Icon: getIssuerIcon(account.issuer, account.favorite),
      Score: score,
      Tails: this.buildAccountTails(account, otp, revealed),
      Preview: buildAccountPreview(account, otp, this.settings, { revealCode: revealed }),
      Actions: actions
    }
  }

  private buildResetVaultResult(score = 900): Result {
    if (this.resetArmed) {
      return {
        Id: "totp-cmd-reset",
        Title: "⚠️ Confirm Reset - Press Enter Again to Wipe Vault",
        SubTitle: "Permanently deletes all TOTP codes, master password, vault.json & vault.bak.json",
        Icon: ACTION_ICONS.trash,
        Score: score,
        Tails: [{ Type: "text", Text: "PRESS ENTER TO CONFIRM", TextCategory: "danger" }],
        Preview: {
          PreviewType: "markdown",
          PreviewData: [
            "## ⚠️ Final Confirmation",
            "",
            "Press **Enter** again to permanently delete:",
            "- **All** saved TOTP / HOTP / Steam Guard codes",
            "- The **master password** & encryption settings",
            "- `vault.json` and `vault.bak.json`",
            "",
            "Choose **Cancel Reset** (or press `Esc`) to keep your data."
          ].join("\n"),
          PreviewTags: [{ Label: "Armed", Tooltip: "Second Enter executes reset" }]
        },
        Actions: [
          {
            Id: "reset-vault-confirm",
            Name: "Confirm & Reset Vault Now",
            Icon: ACTION_ICONS.trash,
            IsDefault: true,
            PreventHideAfterAction: true,
            Action: async (ctx) => {
              try {
                this.resetArmed = false
                this.deleteAllArmed = false
                this.vault.resetVault()
                this.trackedResults.clear()
                this.revealedIds.clear()
                this.qrPreviewIds.clear()
                await this.toast(ctx, "Vault reset complete - all codes and master password deleted.")
                const triggers = await this.api.GetTriggerKeywords(ctx, {})
                const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
                await this.api.ChangeQuery(ctx, { QueryType: "input", QueryText: `${kw} ` })
              } catch (err) {
                await this.toast(ctx, (err as Error).message, "Reset Failed")
              }
            }
          },
          {
            Id: "reset-vault-cancel",
            Name: "Cancel Reset",
            Icon: ACTION_ICONS.shield,
            ShowInToolbar: true,
            PreventHideAfterAction: true,
            Action: async (ctx) => {
              this.resetArmed = false
              await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: "totp-cmd-reset" })
            }
          }
        ]
      }
    }

    return {
      Id: "totp-cmd-reset",
      Title: "Reset Vault (Delete All Codes & Master Password)",
      SubTitle: "Press Enter twice to wipe everything - use this if you forgot your master password",
      Icon: ACTION_ICONS.trash,
      Score: score,
      Preview: {
        PreviewType: "markdown",
        PreviewData: [
          "## Reset Vault",
          "",
          "Use this if you want a fresh start or **forgot your master password**.",
          "",
          "This permanently deletes:",
          "- All saved TOTP / HOTP / Steam Guard codes",
          "- The master password & encryption configuration",
          "- `vault.json` and `vault.bak.json` backup snapshot",
          "",
          "Press **Enter** to arm confirmation, then **Enter** again to reset. No password or typing required."
        ].join("\n"),
        PreviewTags: [{ Label: "Destructive", Tooltip: "Permanently wipes vault" }]
      },
      Actions: [
        {
          Id: "reset-vault-arm",
          Name: "Reset Vault (2-step confirm)",
          Icon: ACTION_ICONS.trash,
          IsDefault: true,
          PreventHideAfterAction: true,
          Action: async (ctx) => {
            this.resetArmed = true
            await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: "totp-cmd-reset" })
          }
        }
      ]
    }
  }

  private buildLockedResults(): QueryResponse {
    const unlockResult: Result = {
      Id: "totp-unlock",
      Title: "Vault is Locked",
      SubTitle: "Press Enter and enter your master password to unlock your 2FA codes",
      Icon: ACTION_ICONS.lock,
      Score: 1000,
      Preview: buildSecurityPreview(true, this.vault.getVaultPath(), 0),
      Actions: [
        {
          Id: "unlock-form",
          Type: "form",
          Name: "Unlock Vault",
          Icon: ACTION_ICONS.unlock,
          IsDefault: true,
          PreventHideAfterAction: true,
          Form: [formPassword("password", "Master Password", "Enter your vault master password", true)],
          OnSubmit: async (ctx, formCtx) => {
            try {
              this.vault.unlock(formCtx.Values.password)
              await this.toast(ctx, `Vault unlocked (${this.vault.listAccounts().length} accounts)`)
              await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "Unlock Failed")
            }
          }
        }
      ]
    }
    return { Results: [unlockResult, this.buildResetVaultResult(500)] }
  }

  private buildAddResult(): Result {
    return {
      Id: "totp-cmd-add",
      Title: "Add New 2FA Account",
      SubTitle: "Paste an otpauth:// / Google Migration URI, or enter a Base32 secret manually",
      Icon: ACTION_ICONS.add,
      Score: 950,
      Preview: {
        PreviewType: "markdown",
        PreviewData: [
          "## Add Account",
          "",
          "Choose either:",
          "- **Paste URI**: Supports `otpauth://totp/...`, `otpauth://hotp/...`, `steam://...`, or **Google Authenticator** `otpauth-migration://offline?data=...`",
          "- **Manual Entry**: Enter issuer, account label, and Base32 secret key",
          "",
          "Tip: To add directly from a QR code on your screen, run **`totp scan`**!"
        ].join("\n")
      },
      Actions: [
        {
          Id: "add-manual",
          Type: "form",
          Name: "Add Manually",
          Icon: ACTION_ICONS.add,
          IsDefault: true,
          PreventHideAfterAction: true,
          Form: [
            formText("issuer", "Issuer / Service", "", "e.g. GitHub, Google, AWS", true),
            formText("label", "Account / Email", "", "e.g. alice@example.com"),
            formText("secret", "Secret Key (Base32)", "", "e.g. JBSWY3DPEHPK3PXP", true),
            formText("group", "Group / Folder", "", "Optional folder name"),
            formSelect("type", "Type", "totp", [
              { Label: "TOTP (Time-based)", Value: "totp" },
              { Label: "HOTP (Counter-based)", Value: "hotp" },
              { Label: "Steam Guard (5 chars)", Value: "steam" }
            ]),
            formSelect("algorithm", "Algorithm", "SHA1", [
              { Label: "SHA1 (Standard)", Value: "SHA1" },
              { Label: "SHA256", Value: "SHA256" },
              { Label: "SHA512", Value: "SHA512" }
            ]),
            formText("digits", "Digits", "6", "6 or 8 (Steam always uses 5)"),
            formText("period", "Period (seconds)", "30", "Usually 30"),
            formText("note", "Note", "", "Optional note", false, 2)
          ],
          OnSubmit: async (ctx, formCtx) => {
            try {
              const v = formCtx.Values
              const acc = this.vault.addAccount({
                issuer: v.issuer,
                label: v.label,
                secret: v.secret,
                group: v.group,
                type: (v.type as OtpType) || "totp",
                algorithm: (v.algorithm as OtpAlgorithm) || "SHA1",
                digits: Number.parseInt(v.digits, 10) || 6,
                period: Number.parseInt(v.period, 10) || 30,
                note: v.note
              })
              await this.toast(ctx, `Added ${acc.issuer}`)
              const triggers = await this.api.GetTriggerKeywords(ctx, {})
              const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
              await this.api.ChangeQuery(ctx, { QueryType: "input", QueryText: `${kw} ` })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "Add Failed")
            }
          }
        },
        {
          Id: "add-uri",
          Type: "form",
          Name: "Add from otpauth:// or Google Migration URI",
          Icon: ACTION_ICONS.key,
          ShowInToolbar: true,
          PreventHideAfterAction: true,
          Form: [
            formText(
              "uri",
              "URI(s)",
              "",
              "Paste otpauth://, steam://, or otpauth-migration:// URIs (one per line)",
              true,
              4
            ),
            formText("group", "Assign Group (optional)", "", "Applied to all imported URIs")
          ],
          OnSubmit: async (ctx, formCtx) => {
            try {
              const parsed = importFromText(formCtx.Values.uri)
              const group = formCtx.Values.group?.trim()
              const inputs = group ? parsed.accounts.map((a) => ({ ...a, group: a.group || group })) : parsed.accounts
              if (inputs.length === 1 && !formCtx.Values.uri.includes("otpauth-migration://")) {
                const one = normalizeAccount(parseOtpAuthUri(formCtx.Values.uri.trim()))
                if (group) one.group = group
                const stats = this.vault.importAccounts([one], true)
                await this.toast(ctx, stats.added > 0 ? `Added ${one.issuer}` : `${one.issuer} already exists`)
              } else {
                const stats = this.vault.importAccounts(inputs, true)
                await this.toast(ctx, `Imported ${stats.added} account(s) (${stats.skipped} skipped)`)
              }
              const triggers = await this.api.GetTriggerKeywords(ctx, {})
              const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
              await this.api.ChangeQuery(ctx, { QueryType: "input", QueryText: `${kw} ` })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "Import URI Failed")
            }
          }
        }
      ]
    }
  }

  private buildScanResult(): Result {
    return {
      Id: "totp-cmd-scan",
      Title: "Scan QR Code from Screen",
      SubTitle: "Capture any 2FA or Google Authenticator export QR code directly from your display",
      Icon: ACTION_ICONS.scan,
      Score: 940,
      Preview: {
        PreviewType: "markdown",
        PreviewData: [
          "## Screen QR Scanner",
          "",
          "Press **Enter** to drag a box around any 2FA QR code on your screen.",
          "",
          "Supports:",
          "- Standard `otpauth://` QR codes from any website",
          "- **Google Authenticator** multi-account `otpauth-migration://` transfer QR codes",
          "- **Steam Guard** QR URIs",
          "",
          "Or choose **Scan QR from PNG File** in the action toolbar."
        ].join("\n")
      },
      Actions: [
        {
          Id: "scan-screen",
          Name: "Start Screenshot Scan",
          Icon: ACTION_ICONS.scan,
          IsDefault: true,
          PreventHideAfterAction: true,
          Action: async (ctx) => {
            const shot = await this.api.Screenshot(ctx, {
              HideAnnotationToolbar: true,
              AutoConfirm: true
            })
            if (!shot.Success || !shot.ScreenshotPath) {
              if (shot.ErrMsg) await this.toast(ctx, `Screenshot cancelled: ${shot.ErrMsg}`)
              return
            }
            try {
              const decoded = decodeQrFromPngFile(shot.ScreenshotPath)
              if (!decoded) {
                await this.toast(ctx, "No QR code detected in the captured region.", "Scan Result")
                return
              }
              const imported = importFromText(decoded)
              const stats = this.vault.importAccounts(imported.accounts, true)
              await this.toast(
                ctx,
                `Scanned ${imported.format}: added ${stats.added}, skipped ${stats.skipped} duplicate(s).`
              )
              const triggers = await this.api.GetTriggerKeywords(ctx, {})
              const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
              await this.api.ChangeQuery(ctx, { QueryType: "input", QueryText: `${kw} ` })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "QR Scan Failed")
            }
          }
        },
        {
          Id: "scan-file",
          Type: "form",
          Name: "Scan QR from PNG File",
          Icon: ACTION_ICONS.import,
          ShowInToolbar: true,
          PreventHideAfterAction: true,
          Form: [formFile("file", "PNG Image File", ["png"], "Select a PNG screenshot containing a QR code")],
          OnSubmit: async (ctx, formCtx) => {
            try {
              const imported = importFromFile(formCtx.Values.file)
              const stats = this.vault.importAccounts(imported.accounts, true)
              await this.toast(ctx, `Added ${stats.added} account(s) from QR image (${stats.skipped} skipped).`)
              await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "QR File Failed")
            }
          }
        }
      ]
    }
  }

  private buildImportResult(): Result {
    const preview = buildImportPreview()
    return {
      Id: "totp-cmd-import",
      Title: "Import from Another Authenticator App",
      SubTitle: "Aegis, 2FAS, Google Auth, Bitwarden, Proton, Ente, andOTP, FreeOTP+, Raivo, CSV, QR",
      Icon: ACTION_ICONS.import,
      Score: 930,
      Preview: preview,
      Actions: [
        {
          Id: "import-file",
          Type: "form",
          Name: "Import from Backup File",
          Icon: ACTION_ICONS.import,
          IsDefault: true,
          PreventHideAfterAction: true,
          Form: [
            formFile(
              "file",
              "Backup File",
              ["json", "2fas", "txt", "csv", "aes", "png"],
              "Supports JSON, .2fas, .txt, .csv, .aes (andOTP), and .png QR codes"
            ),
            formPassword("password", "Backup Password (optional)", "Required only for encrypted Aegis / 2FAS / andOTP / Wox backups"),
            formText("group", "Assign Group (optional)", "", "Fallback group if backup has no folder/group"),
            formCheckbox("skipDuplicates", "Skip duplicate accounts", true)
          ],
          OnSubmit: async (ctx, formCtx) => {
            try {
              const v = formCtx.Values
              const res = importFromFile(v.file, v.password || undefined)
              if (res.requiresPassword) {
                await this.toast(ctx, `${res.format}: please enter the backup password in the Password field.`, "Password Required")
                return
              }
              if (res.accounts.length === 0) {
                const msg = res.warnings[0] ?? "No valid accounts found in file."
                await this.toast(ctx, msg, res.format)
                return
              }
              const group = v.group?.trim()
              const inputs = group ? res.accounts.map((a) => ({ ...a, group: a.group || group })) : res.accounts
              const stats = this.vault.importAccounts(inputs, parseBool(v.skipDuplicates, true))
              const warnSuffix = res.warnings.length > 0 ? ` (${res.warnings.length} warning(s))` : ""
              await this.toast(
                ctx,
                `[${res.format}] Added ${stats.added}, skipped ${stats.skipped}, failed ${stats.failed}${warnSuffix}`
              )
              const triggers = await this.api.GetTriggerKeywords(ctx, {})
              const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
              await this.api.ChangeQuery(ctx, { QueryType: "input", QueryText: `${kw} ` })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "Import Failed")
            }
          }
        },
        {
          Id: "import-text",
          Type: "form",
          Name: "Import from Pasted Text / JSON / URIs",
          Icon: ACTION_ICONS.paste,
          ShowInToolbar: true,
          PreventHideAfterAction: true,
          Form: [
            formText("content", "Pasted Content", "", "Paste JSON backup, CSV, otpauth:// lines, or otpauth-migration:// URI", true, 6),
            formPassword("password", "Backup Password (optional)", "Required only for encrypted JSON backups"),
            formText("group", "Assign Group (optional)", ""),
            formCheckbox("skipDuplicates", "Skip duplicate accounts", true)
          ],
          OnSubmit: async (ctx, formCtx) => {
            try {
              const v = formCtx.Values
              const res = importFromText(v.content, v.password || undefined)
              if (res.requiresPassword) {
                await this.toast(ctx, `${res.format}: please enter the backup password.`, "Password Required")
                return
              }
              if (res.accounts.length === 0) {
                await this.toast(ctx, res.warnings[0] ?? "No accounts found.", res.format)
                return
              }
              const group = v.group?.trim()
              const inputs = group ? res.accounts.map((a) => ({ ...a, group: a.group || group })) : res.accounts
              const stats = this.vault.importAccounts(inputs, parseBool(v.skipDuplicates, true))
              await this.toast(ctx, `[${res.format}] Added ${stats.added}, skipped ${stats.skipped}, failed ${stats.failed}`)
              const triggers = await this.api.GetTriggerKeywords(ctx, {})
              const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
              await this.api.ChangeQuery(ctx, { QueryType: "input", QueryText: `${kw} ` })
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "Import Failed")
            }
          }
        }
      ]
    }
  }

  private buildExportResult(): Result {
    const accounts = this.vault.listAccounts()
    return {
      Id: "totp-cmd-export",
      Title: "Export Vault Backup",
      SubTitle: `Export ${accounts.length} account(s) as Encrypted JSON, Aegis JSON, otpauth:// list, or CSV`,
      Icon: ACTION_ICONS.export,
      Score: 920,
      Preview: buildExportPreview(accounts.length, this.vault.isEncrypted()),
      Actions: [
        {
          Id: "export-form",
          Type: "form",
          Name: "Export to File",
          Icon: ACTION_ICONS.export,
          IsDefault: true,
          PreventHideAfterAction: true,
          Form: [
            formSelect("format", "Export Format", "wox-encrypted", [
              { Label: "Wox Encrypted Backup (.woxtotp.json) - Recommended", Value: "wox-encrypted" },
              { Label: "Aegis-Compatible JSON (Plaintext)", Value: "aegis-json" },
              { Label: "otpauth:// URI List (.txt Plaintext)", Value: "otpauth-txt" },
              { Label: "CSV Spreadsheet (Plaintext)", Value: "csv" }
            ]),
            formPassword("password", "Encryption Password", "Required for Wox Encrypted Backup (min 4 chars)"),
            formText(
              "outputPath",
              "Save Path (optional)",
              "",
              "Leave blank to save on Desktop with a timestamped filename"
            )
          ],
          OnSubmit: async (ctx, formCtx) => {
            try {
              const v = formCtx.Values
              const format = (v.format as ExportFormat) || "wox-encrypted"
              const content = exportAccounts(this.vault.listAccounts(), format, v.password || undefined)
              const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)
              const defaultFile = join(homedir(), "Desktop", `totp-backup-${stamp}.${exportExtension(format)}`)
              const target = v.outputPath?.trim() || defaultFile
              writeExportFile(target, content)
              if (existsSync(target)) {
                await this.api.Copy(ctx, { type: "text", text: target })
                await this.toast(ctx, `Exported ${accounts.length} account(s) to ${target} (path copied)`)
              }
            } catch (err) {
              await this.toast(ctx, (err as Error).message, "Export Failed")
            }
          }
        },
        {
          Id: "export-clipboard",
          Name: "Copy All otpauth:// URIs to Clipboard",
          Icon: ACTION_ICONS.copy,
          ShowInToolbar: true,
          Action: async (ctx) => {
            const content = exportAccounts(this.vault.listAccounts(), "otpauth-txt")
            await this.api.Copy(ctx, { type: "text", text: content })
            await this.toast(ctx, `Copied ${accounts.length} otpauth:// URI(s) - treat clipboard as sensitive!`)
          }
        }
      ]
    }
  }

  private buildSecurityResults(): Result[] {
    const isEnc = this.vault.isEncrypted()
    const accounts = this.vault.listAccounts()
    const preview = buildSecurityPreview(isEnc, this.vault.getVaultPath(), accounts.length)
    const results: Result[] = []

    if (!isEnc) {
      results.push({
        Id: "totp-sec-enable",
        Title: "Enable Master Password Encryption",
        SubTitle: "Protect your 2FA secrets at rest with AES-256-GCM + scrypt",
        Icon: ACTION_ICONS.shield,
        Score: 950,
        Preview: preview,
        Actions: [
          {
            Id: "set-pw",
            Type: "form",
            Name: "Set Master Password",
            Icon: ACTION_ICONS.lock,
            IsDefault: true,
            PreventHideAfterAction: true,
            Form: [
              formPassword("password", "New Master Password", "Minimum 4 characters", true),
              formPassword("confirm", "Confirm Master Password", "Re-enter password", true)
            ],
            OnSubmit: async (ctx, formCtx) => {
              const { password, confirm } = formCtx.Values
              if (password !== confirm) {
                await this.toast(ctx, "Passwords do not match.", "Error")
                return
              }
              try {
                this.vault.setMasterPassword(password)
                await this.toast(ctx, "Vault is now encrypted with AES-256-GCM + scrypt!")
                await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
              } catch (err) {
                await this.toast(ctx, (err as Error).message, "Error")
              }
            }
          }
        ]
      })
    } else {
      results.push(
        {
          Id: "totp-sec-lock",
          Title: "Lock Vault Now",
          SubTitle: "Clear decrypted secrets and key from memory immediately",
          Icon: ACTION_ICONS.lock,
          Score: 960,
          Preview: preview,
          Actions: [
            {
              Id: "lock-now",
              Name: "Lock Vault",
              Icon: ACTION_ICONS.lock,
              IsDefault: true,
              PreventHideAfterAction: true,
              Action: async (ctx) => {
                this.vault.lock()
                this.trackedResults.clear()
                this.revealedIds.clear()
                this.qrPreviewIds.clear()
                await this.toast(ctx, "Vault locked.")
                await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
              }
            }
          ]
        },
        {
          Id: "totp-sec-change",
          Title: "Change Master Password",
          SubTitle: "Re-encrypt vault with a new password and fresh random salt",
          Icon: ACTION_ICONS.shield,
          Score: 940,
          Preview: preview,
          Actions: [
            {
              Id: "change-pw",
              Type: "form",
              Name: "Change Master Password",
              Icon: ACTION_ICONS.key,
              IsDefault: true,
              PreventHideAfterAction: true,
              Form: [
                formPassword("current", "Current Master Password", "", true),
                formPassword("newPassword", "New Master Password", "Minimum 4 characters", true),
                formPassword("confirm", "Confirm New Password", "", true)
              ],
              OnSubmit: async (ctx, formCtx) => {
                const { current, newPassword, confirm } = formCtx.Values
                if (newPassword !== confirm) {
                  await this.toast(ctx, "New passwords do not match.", "Error")
                  return
                }
                try {
                  this.vault.changeMasterPassword(current, newPassword)
                  await this.toast(ctx, "Master password updated.")
                } catch (err) {
                  await this.toast(ctx, (err as Error).message, "Error")
                }
              }
            }
          ]
        },
        {
          Id: "totp-sec-disable",
          Title: "Remove Master Password",
          SubTitle: "Store vault unencrypted on disk (not recommended on shared devices)",
          Icon: ACTION_ICONS.unlock,
          Score: 910,
          Preview: preview,
          Actions: [
            {
              Id: "remove-pw",
              Type: "form",
              Name: "Disable Encryption",
              Icon: ACTION_ICONS.unlock,
              IsDefault: true,
              PreventHideAfterAction: true,
              Form: [
                formPassword("current", "Current Master Password", "Confirm your identity", true),
                formCheckbox("confirm", "Yes, store my vault unencrypted", false)
              ],
              OnSubmit: async (ctx, formCtx) => {
                if (!parseBool(formCtx.Values.confirm, false)) {
                  await this.toast(ctx, "Cancelled.")
                  return
                }
                try {
                  this.vault.removeMasterPassword(formCtx.Values.current)
                  await this.toast(ctx, "Master password removed.")
                  await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
                } catch (err) {
                  await this.toast(ctx, (err as Error).message, "Error")
                }
              }
            }
          ]
        }
      )
    }

    if (accounts.length > 0) {
      if (this.deleteAllArmed) {
        results.push({
          Id: "totp-sec-delete-all",
          Title: `⚠️ Confirm - Press Enter Again to Delete All ${accounts.length} Codes`,
          SubTitle: "Keeps your master password (a vault.bak.json snapshot of the previous state is saved)",
          Icon: ACTION_ICONS.trash,
          Score: 850,
          Tails: [{ Type: "text", Text: "PRESS ENTER TO DELETE", TextCategory: "danger" }],
          Preview: preview,
          Actions: [
            {
              Id: "delete-all-confirm",
              Name: `Confirm & Delete All ${accounts.length} Codes`,
              Icon: ACTION_ICONS.trash,
              IsDefault: true,
              PreventHideAfterAction: true,
              Action: async (ctx) => {
                try {
                  this.deleteAllArmed = false
                  const removed = this.vault.deleteAllAccounts()
                  this.trackedResults.clear()
                  this.revealedIds.clear()
                  this.qrPreviewIds.clear()
                  await this.toast(ctx, `Deleted all ${removed} TOTP code(s).`)
                  await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: false })
                } catch (err) {
                  await this.toast(ctx, (err as Error).message, "Delete All Failed")
                }
              }
            },
            {
              Id: "delete-all-cancel",
              Name: "Cancel",
              Icon: ACTION_ICONS.shield,
              ShowInToolbar: true,
              PreventHideAfterAction: true,
              Action: async (ctx) => {
                this.deleteAllArmed = false
                await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: "totp-sec-delete-all" })
              }
            }
          ]
        })
      } else {
        results.push({
          Id: "totp-sec-delete-all",
          Title: `Delete All TOTP Codes (${accounts.length})`,
          SubTitle: "Press Enter twice to remove all accounts (keeps your master password)",
          Icon: ACTION_ICONS.trash,
          Score: 850,
          Preview: preview,
          Actions: [
            {
              Id: "delete-all-arm",
              Name: "Delete All TOTP Codes (2-step confirm)",
              Icon: ACTION_ICONS.trash,
              IsDefault: true,
              PreventHideAfterAction: true,
              Action: async (ctx) => {
                this.deleteAllArmed = true
                await this.api.RefreshQuery(ctx, { PreserveSelectedIndex: true, SelectedResultId: "totp-sec-delete-all" })
              }
            }
          ]
        })
      }
    }

    results.push(this.buildResetVaultResult(820))

    results.push({
      Id: "totp-sec-folder",
      Title: "Copy Vault File Path",
      SubTitle: this.vault.getVaultPath(),
      Icon: ACTION_ICONS.info,
      Score: 800,
      Preview: preview,
      Actions: [
        {
          Id: "copy-path",
          Name: "Copy Path",
          Icon: ACTION_ICONS.copy,
          IsDefault: true,
          Action: async (ctx) => {
            await this.api.Copy(ctx, { type: "text", text: this.vault.getVaultPath() })
            await this.toast(ctx, "Copied vault path.")
          }
        },
        {
          Id: "reveal-file",
          Name: "Open Vault Folder",
          Icon: ACTION_ICONS.info,
          Action: async (ctx) => {
            try {
              await this.api.OpenDataFile(ctx, { Path: "vault.json", Reveal: true })
            } catch {
              await this.api.Copy(ctx, { type: "text", text: this.vault.getDataDir() })
              await this.toast(ctx, `Copied folder path: ${this.vault.getDataDir()}`)
            }
          }
        }
      ]
    })

    return results
  }

  private buildRefinements(accounts: OtpAccount[]): QueryRefinement[] {
    if (accounts.length === 0) return []
    const groups = this.vault.listGroups()
    const filterOptions = [
      { Value: "all", Title: "All", Count: accounts.length },
      { Value: "fav", Title: "Favorites", Count: accounts.filter((a) => a.favorite).length },
      { Value: "totp", Title: "TOTP", Count: accounts.filter((a) => a.type === "totp").length },
      ...(accounts.some((a) => a.type === "hotp")
        ? [{ Value: "hotp", Title: "HOTP", Count: accounts.filter((a) => a.type === "hotp").length }]
        : []),
      ...(accounts.some((a) => a.type === "steam")
        ? [{ Value: "steam", Title: "Steam", Count: accounts.filter((a) => a.type === "steam").length }]
        : []),
      ...groups.map((g) => ({
        Value: `group:${g}`,
        Title: g,
        Count: accounts.filter((a) => a.group === g).length
      }))
    ]

    return [
      {
        Id: "filter",
        Title: "Filter",
        Type: "singleSelect",
        Options: filterOptions,
        DefaultValue: ["all"],
        Hotkey: "Ctrl+Shift+G",
        Persist: false
      },
      {
        Id: "sort",
        Title: "Sort",
        Type: "singleSelect",
        Options: [
          { Value: "smart", Title: "Smart (Pinned + Used)" },
          { Value: "name", Title: "Name (A–Z)" },
          { Value: "expiring", Title: "Expiring Soon" },
          { Value: "recent", Title: "Recently Added" }
        ],
        DefaultValue: ["smart"],
        Hotkey: "Ctrl+Shift+O",
        Persist: true
      }
    ]
  }

  async query(ctx: Context, query: Query): Promise<QueryResponse> {
    this.liveCtx = ctx
    this.inPluginQuery = true
    this.trackedResults.clear()
    this.vault.maybeAutoLock(this.settings.autoLockMinutes)

    const cmd = (query.Command ?? "").trim().toLowerCase()
    const search = (query.Search ?? "").trim()

    // Reset command works even while locked (forgotten master password recovery)
    if (cmd === "reset" || cmd === "factory-reset" || cmd === "wipe") {
      return { Results: [this.buildResetVaultResult(1000)] }
    }

    // Lock command works even while already locked
    if (cmd === "lock") {
      if (!this.vault.isEncrypted()) {
        return {
          Results: [
            {
              Id: "totp-no-pw",
              Title: "Master Password Not Set",
              SubTitle: "Enable encryption first to lock your vault",
              Icon: ACTION_ICONS.shield,
              Preview: buildSecurityPreview(false, this.vault.getVaultPath(), this.vault.listAccounts().length),
              Actions: [
                {
                  Id: "go-security",
                  Name: "Open Security Settings",
                  Icon: ACTION_ICONS.shield,
                  IsDefault: true,
                  PreventHideAfterAction: true,
                  Action: async (cbCtx) => {
                    const triggers = await this.api.GetTriggerKeywords(cbCtx, {})
                    const kw = triggers.TriggerKeywords.find((k) => k !== "*") ?? "totp"
                    await this.api.ChangeQuery(cbCtx, { QueryType: "input", QueryText: `${kw} security ` })
                  }
                }
              ]
            }
          ]
        }
      }
      if (!this.vault.isLocked()) {
        this.vault.lock()
        this.revealedIds.clear()
        this.qrPreviewIds.clear()
      }
      return this.buildLockedResults()
    }

    // If vault is locked, gate everything behind unlock form
    if (this.vault.isLocked()) {
      return this.buildLockedResults()
    }

    this.vault.touch()

    // Handle dedicated sub-commands
    if (cmd === "add") {
      return { Results: [this.buildAddResult()] }
    }
    if (cmd === "scan") {
      return { Results: [this.buildScanResult()] }
    }
    if (cmd === "import") {
      return { Results: [this.buildImportResult()] }
    }
    if (cmd === "export") {
      return { Results: [this.buildExportResult()] }
    }
    if (cmd === "security" || cmd === "sec" || cmd === "vault") {
      return { Results: this.buildSecurityResults() }
    }

    // Main query: search accounts + quick onboarding / commands
    const allAccounts = this.vault.listAccounts()

    if (allAccounts.length === 0) {
      return {
        Results: [
          this.buildAddResult(),
          this.buildScanResult(),
          this.buildImportResult(),
          ...this.buildSecurityResults().slice(0, 1)
        ]
      }
    }

    const filterVal = query.Refinements?.filter ?? "all"
    const sortVal = query.Refinements?.sort ?? "smart"

    const filtered = allAccounts.filter((acc) => {
      if (filterVal === "fav") return Boolean(acc.favorite)
      if (filterVal === "totp") return acc.type === "totp"
      if (filterVal === "hotp") return acc.type === "hotp"
      if (filterVal === "steam") return acc.type === "steam"
      if (filterVal.startsWith("group:")) return acc.group === filterVal.slice("group:".length)
      return true
    })

    const matched: { account: OtpAccount; score: number }[] = []
    for (const acc of filtered) {
      const m = matchesQuery(acc, search)
      if (m.matched) {
        matched.push({ account: acc, score: m.score })
      }
    }

    const now = Date.now()
    matched.sort((a, b) => {
      if (search) {
        return b.score - a.score || a.account.issuer.localeCompare(b.account.issuer)
      }
      if (sortVal === "name") {
        if (Boolean(a.account.favorite) !== Boolean(b.account.favorite)) {
          return a.account.favorite ? -1 : 1
        }
        return a.account.issuer.localeCompare(b.account.issuer) || a.account.label.localeCompare(b.account.label)
      }
      if (sortVal === "expiring") {
        const ra = a.account.type === "hotp" ? 999 : generateOtp(a.account, now).remainingSeconds
        const rb = b.account.type === "hotp" ? 999 : generateOtp(b.account, now).remainingSeconds
        return ra - rb || a.account.issuer.localeCompare(b.account.issuer)
      }
      if (sortVal === "recent") {
        return b.account.createdAt - a.account.createdAt
      }
      // smart: pinned first, then usage count, then alphabetical
      if (Boolean(a.account.favorite) !== Boolean(b.account.favorite)) {
        return a.account.favorite ? -1 : 1
      }
      const usageDiff = (b.account.usageCount ?? 0) - (a.account.usageCount ?? 0)
      if (usageDiff !== 0) return usageDiff
      return a.account.issuer.localeCompare(b.account.issuer)
    })

    const results: Result[] = matched.map((m, idx) =>
      this.buildAccountResult(m.account, 1000 - Math.min(idx, 500))
    )

    // Ensure live ticking timer runs while viewing TOTP codes
    if (results.length > 0) {
      this.startLiveTimer()
    }

    return {
      Results: results,
      Refinements: this.buildRefinements(allAccounts),
      Layout: {
        ResultPreviewWidthRatio: 0.44
      },
      EmptyState: search
        ? {
            Title: `No 2FA accounts matching "${search}"`,
            SubTitle: "Try totp add, totp scan, or totp import"
          }
        : undefined
    }
  }
}

export const plugin = new TotpAuthPlugin()
