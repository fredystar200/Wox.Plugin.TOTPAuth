import { isValidBase32, normalizeAlgorithm, normalizeBase32, parseOtpAuthUri } from "../otp"
import type { ImportResult, OtpAccountInput } from "../types"

export function parseCsvRows(text: string): string[][] {
  const clean = text.replace(/^\uFEFF/, "")
  const rows: string[][] = []
  let row: string[] = []
  let field = ""
  let inQuotes = false

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]
    const next = clean[i + 1]

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"'
        i++
      } else if (ch === '"') {
        inQuotes = false
      } else {
        field += ch
      }
      continue
    }

    if (ch === '"') {
      inQuotes = true
    } else if (ch === ",") {
      row.push(field)
      field = ""
    } else if (ch === "\r" && next === "\n") {
      row.push(field)
      field = ""
      if (row.some((c) => c.trim().length > 0)) rows.push(row)
      row = []
      i++
    } else if (ch === "\n" || ch === "\r") {
      row.push(field)
      field = ""
      if (row.some((c) => c.trim().length > 0)) rows.push(row)
      row = []
    } else {
      field += ch
    }
  }

  row.push(field)
  if (row.some((c) => c.trim().length > 0)) rows.push(row)
  return rows
}

function findCol(headers: string[], candidates: string[]): number {
  for (const cand of candidates) {
    const exact = headers.indexOf(cand)
    if (exact !== -1) return exact
  }
  for (const cand of candidates) {
    const partial = headers.findIndex((h) => h.includes(cand))
    if (partial !== -1) return partial
  }
  return -1
}

export function tryImportCsv(text: string): ImportResult | null {
  const rows = parseCsvRows(text)
  if (rows.length < 2) return null

  const headers = rows[0].map((h) => h.trim().toLowerCase().replace(/[^a-z0-9_]/g, ""))
  const uriCol = findCol(headers, ["otpauth", "uri", "url", "totpuri"])
  const secretCol = findCol(headers, ["secret", "totp", "otpsecret", "otp", "key", "token", "twofactor"])
  if (uriCol === -1 && secretCol === -1) return null

  const issuerCol = findCol(headers, ["issuer", "service", "provider", "site", "website"])
  const labelCol = findCol(headers, ["account", "label", "username", "loginusername", "login", "email", "user", "name", "title"])
  const groupCol = findCol(headers, ["group", "folder", "category", "tags"])
  const noteCol = findCol(headers, ["note", "notes", "comment", "comments"])
  const typeCol = findCol(headers, ["type", "kind", "method"])
  const algoCol = findCol(headers, ["algorithm", "algo", "hash"])
  const digitsCol = findCol(headers, ["digits", "length"])
  const periodCol = findCol(headers, ["period", "interval", "timer", "step"])
  const counterCol = findCol(headers, ["counter"])

  const accounts: OtpAccountInput[] = []
  const warnings: string[] = []

  for (let i = 1; i < rows.length; i++) {
    const row = rows[i]
    const uriVal = uriCol !== -1 ? (row[uriCol] ?? "").trim() : ""
    const secretVal = secretCol !== -1 ? (row[secretCol] ?? "").trim() : ""
    const groupVal = groupCol !== -1 ? (row[groupCol] ?? "").trim() : ""
    const noteVal = noteCol !== -1 ? (row[noteCol] ?? "").trim() : ""

    const candidateUri = uriVal.startsWith("otpauth://") || uriVal.startsWith("steam://")
      ? uriVal
      : secretVal.startsWith("otpauth://") || secretVal.startsWith("steam://")
        ? secretVal
        : ""

    if (candidateUri) {
      try {
        const parsed = parseOtpAuthUri(candidateUri)
        if (groupVal) parsed.group = groupVal
        if (noteVal) parsed.note = noteVal
        accounts.push(parsed)
      } catch (err) {
        warnings.push(`Row ${i + 1}: ${(err as Error).message}`)
      }
      continue
    }

    if (!secretVal) continue
    const normalizedSecret = normalizeBase32(secretVal)
    if (!isValidBase32(normalizedSecret)) {
      warnings.push(`Row ${i + 1}: invalid Base32 secret skipped`)
      continue
    }

    const issuer = issuerCol !== -1 ? (row[issuerCol] ?? "").trim() : ""
    const label = labelCol !== -1 ? (row[labelCol] ?? "").trim() : ""
    const typeRaw = typeCol !== -1 ? (row[typeCol] ?? "").trim().toLowerCase() : "totp"
    const type = typeRaw === "steam" ? "steam" : typeRaw === "hotp" ? "hotp" : "totp"
    const digits = digitsCol !== -1 ? Number.parseInt(row[digitsCol] ?? "", 10) : 6
    const period = periodCol !== -1 ? Number.parseInt(row[periodCol] ?? "", 10) : 30
    const counter = counterCol !== -1 ? Number.parseInt(row[counterCol] ?? "", 10) : 0

    accounts.push({
      issuer: issuer || label || "Account",
      label,
      secret: normalizedSecret,
      type,
      algorithm: normalizeAlgorithm(algoCol !== -1 ? row[algoCol] : "SHA1"),
      digits: type === "steam" ? 5 : Number.isFinite(digits) && digits >= 4 && digits <= 10 ? digits : 6,
      period: Number.isFinite(period) && period > 0 ? period : 30,
      counter: Number.isFinite(counter) && counter >= 0 ? counter : 0,
      group: groupVal || undefined,
      note: noteVal || undefined
    })
  }

  if (accounts.length === 0 && warnings.length === 0) return null
  return { format: "CSV", accounts, warnings }
}
