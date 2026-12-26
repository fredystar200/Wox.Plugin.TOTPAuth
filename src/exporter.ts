import { randomUUID } from "node:crypto"
import { writeFileSync } from "node:fs"
import { encryptVaultWithPassword } from "./crypto"
import { buildOtpAuthUri } from "./otp"
import type { OtpAccount } from "./types"

export type ExportFormat = "wox-encrypted" | "aegis-json" | "otpauth-txt" | "csv"

function csvEscape(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`
  }
  return value
}

export function exportAccounts(accounts: OtpAccount[], format: ExportFormat, password?: string): string {
  switch (format) {
    case "wox-encrypted": {
      if (!password || password.length < 4) {
        throw new Error("Please provide an export password (minimum 4 characters).")
      }
      const { envelope, key } = encryptVaultWithPassword({ version: 1, accounts }, password)
      key.fill(0)
      return JSON.stringify(envelope, null, 2)
    }

    case "aegis-json": {
      const groupMap = new Map<string, string>()
      for (const acc of accounts) {
        if (acc.group && !groupMap.has(acc.group)) {
          groupMap.set(acc.group, randomUUID())
        }
      }
      const groups = [...groupMap.entries()].map(([name, uuid]) => ({ uuid, name }))
      const entries = accounts.map((acc) => ({
        type: acc.type,
        uuid: acc.id,
        name: acc.label || acc.issuer,
        issuer: acc.issuer,
        note: acc.note ?? "",
        favorite: Boolean(acc.favorite),
        info: {
          secret: acc.secret,
          algo: acc.algorithm,
          digits: acc.digits,
          ...(acc.type === "hotp" ? { counter: acc.counter } : { period: acc.period })
        },
        groups: acc.group && groupMap.has(acc.group) ? [groupMap.get(acc.group)!] : []
      }))

      return JSON.stringify(
        {
          version: 1,
          header: { slots: null, params: null },
          db: {
            version: 3,
            entries,
            groups
          }
        },
        null,
        2
      )
    }

    case "otpauth-txt":
      return accounts.map((acc) => buildOtpAuthUri(acc)).join("\n")

    case "csv": {
      const header = ["issuer", "label", "secret", "type", "algorithm", "digits", "period", "counter", "group", "note", "uri"]
      const rows = accounts.map((acc) =>
        [
          acc.issuer,
          acc.label,
          acc.secret,
          acc.type,
          acc.algorithm,
          String(acc.digits),
          String(acc.period),
          String(acc.counter),
          acc.group ?? "",
          acc.note ?? "",
          buildOtpAuthUri(acc)
        ]
          .map(csvEscape)
          .join(",")
      )
      return [header.join(","), ...rows].join("\n")
    }
  }
}

export function exportExtension(format: ExportFormat): string {
  switch (format) {
    case "wox-encrypted":
      return "woxtotp.json"
    case "aegis-json":
      return "json"
    case "otpauth-txt":
      return "txt"
    case "csv":
      return "csv"
  }
}

export function writeExportFile(filePath: string, content: string): void {
  writeFileSync(filePath, content, { encoding: "utf8", mode: 0o600 })
}
