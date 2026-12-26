import type { WoxPreview, WoxViewNode, WoxViewTree } from "@wox-launcher/wox-plugin"
import { SUPPORTED_IMPORT_APPS } from "./importers"
import { formatOtpCode, type GeneratedOtp } from "./otp"
import type { OtpAccount, PluginSettings } from "./types"

function urgencyColor(remainingSeconds: number, isHotp: boolean): { light: string; dark: string } {
  if (isHotp) return { light: "#2563EB", dark: "#60A5FA" }
  if (remainingSeconds <= 5) return { light: "#DC2626", dark: "#F87171" }
  if (remainingSeconds <= 10) return { light: "#D97706", dark: "#FBBF24" }
  return { light: "#059669", dark: "#34D399" }
}

function formatLastUsed(timestampMs?: number): string {
  if (!timestampMs) return "Never"
  const diffSec = Math.max(0, Math.floor((Date.now() - timestampMs) / 1000))
  if (diffSec < 60) return "Just now"
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`
  return `${Math.floor(diffSec / 86400)}d ago`
}

export function buildAccountPreview(
  account: OtpAccount,
  otp: GeneratedOtp,
  settings: PluginSettings,
  options?: { revealSecret?: boolean; revealCode?: boolean }
): WoxPreview {
  const isHotp = account.type === "hotp"
  const hideCode = settings.privacyMode && !options?.revealCode
  const formattedCode = formatOtpCode(otp.code, settings.groupCodeDigits, hideCode)
  const accent = urgencyColor(otp.remainingSeconds, isHotp)

  const headerChildren: WoxViewNode[] = [
    {
      type: "column",
      props: { style: { flex: 1, gap: 2 } },
      children: [
        {
          type: "text",
          props: {
            text: account.issuer,
            style: { fontSize: 18, fontWeight: "bold", color: { light: "#111827", dark: "#F9FAFB" } }
          }
        },
        ...(account.label
          ? [
              {
                type: "text" as const,
                props: {
                  text: account.label,
                  style: { fontSize: 12, color: { light: "#6B7280", dark: "#9CA3AF" } }
                }
              }
            ]
          : [])
      ]
    }
  ]

  if (account.favorite) {
    headerChildren.push({
      type: "badge",
      props: {
        text: "★ Pinned",
        style: {
          fontSize: 11,
          backgroundColor: { light: "#FEF3C7", dark: "#451A03" },
          color: { light: "#B45309", dark: "#FCD34D" }
        }
      }
    })
  }

  const codeCardChildren: WoxViewNode[] = [
    {
      type: "text",
      props: {
        text: isHotp ? `COUNTER #${otp.counter}` : "ONE-TIME PASSWORD",
        style: {
          fontSize: 10,
          fontWeight: "semibold",
          color: { light: "#6B7280", dark: "#9CA3AF" },
          textAlign: "center"
        }
      }
    },
    {
      type: "text",
      key: `otp-code-${account.id}`,
      props: {
        text: formattedCode,
        selectable: true,
        style: {
          fontFamily: "monospace",
          fontSize: 34,
          fontWeight: "bold",
          color: hideCode ? { light: "#6B7280", dark: "#9CA3AF" } : accent,
          textAlign: "center"
        }
      }
    }
  ]

  if (!isHotp) {
    const metaRowChildren: WoxViewNode[] = [
      {
        type: "text",
        key: `otp-rem-${account.id}`,
        props: {
          text: `${otp.remainingSeconds}s remaining`,
          style: { fontSize: 12, fontWeight: "semibold", color: accent }
        }
      }
    ]
    if (settings.showNextCode && otp.nextCode && !hideCode) {
      metaRowChildren.push({
        type: "text",
        key: `otp-next-${account.id}`,
        props: {
          text: `Next: ${formatOtpCode(otp.nextCode, settings.groupCodeDigits, false)}`,
          style: {
            fontFamily: "monospace",
            fontSize: 12,
            color: { light: "#6B7280", dark: "#9CA3AF" }
          }
        }
      })
    }

    codeCardChildren.push(
      {
        type: "progress",
        key: `otp-progress-${account.id}`,
        props: {
          value: otp.progress,
          style: {
            height: 6,
            borderRadius: 3,
            color: accent,
            backgroundColor: { light: "#E5E7EB", dark: "#374151" }
          }
        }
      },
      {
        type: "row",
        props: { style: { justifyContent: "space-between", alignItems: "center" } },
        children: metaRowChildren
      }
    )
  } else if (settings.showNextCode && otp.nextCode && !hideCode) {
    codeCardChildren.push({
      type: "text",
      props: {
        text: `Next (#${otp.counter + 1}): ${formatOtpCode(otp.nextCode, settings.groupCodeDigits, false)}`,
        style: {
          fontFamily: "monospace",
          fontSize: 12,
          textAlign: "center",
          color: { light: "#6B7280", dark: "#9CA3AF" }
        }
      }
    })
  }

  const badgeRow: WoxViewNode[] = [
    {
      type: "badge",
      props: { text: account.type === "steam" ? "STEAM" : account.type.toUpperCase() }
    },
    {
      type: "badge",
      props: { text: account.algorithm }
    },
    {
      type: "badge",
      props: { text: `${account.digits} digits` }
    }
  ]

  if (!isHotp) {
    badgeRow.push({
      type: "badge",
      props: { text: `${account.period}s` }
    })
  }

  if (account.group) {
    badgeRow.push({
      type: "badge",
      props: {
        text: `📁 ${account.group}`,
        style: {
          backgroundColor: { light: "#EFF6FF", dark: "#1E3A5F" },
          color: { light: "#1D4ED8", dark: "#93C5FD" }
        }
      }
    })
  }

  const rootChildren: WoxViewNode[] = [
    {
      type: "row",
      props: { style: { alignItems: "center", gap: 8 } },
      children: headerChildren
    },
    {
      type: "column",
      props: {
        style: {
          padding: 16,
          gap: 10,
          borderRadius: 12,
          borderWidth: 1,
          borderColor: { light: "#E5E7EB", dark: "#374151" },
          backgroundColor: { light: "#F9FAFB", dark: "#111827" }
        }
      },
      children: codeCardChildren
    },
    {
      type: "row",
      props: { wrap: true, style: { gap: 6 } },
      children: badgeRow
    }
  ]

  if (account.note) {
    rootChildren.push({
      type: "column",
      props: {
        style: {
          padding: 10,
          gap: 4,
          borderRadius: 8,
          backgroundColor: { light: "#F3F4F6", dark: "#1F2937" }
        }
      },
      children: [
        {
          type: "text",
          props: { text: "NOTES", style: { fontSize: 10, fontWeight: "semibold", color: { light: "#6B7280", dark: "#9CA3AF" } } }
        },
        {
          type: "text",
          props: { text: account.note, style: { fontSize: 12, color: { light: "#374151", dark: "#D1D5DB" } } }
        }
      ]
    })
  }

  rootChildren.push(
    { type: "divider" },
    {
      type: "row",
      props: { style: { justifyContent: "space-between" } },
      children: [
        {
          type: "text",
          props: {
            text: `Used ${account.usageCount ?? 0}× · Last: ${formatLastUsed(account.lastUsedAt)}`,
            style: { fontSize: 11, color: { light: "#6B7280", dark: "#9CA3AF" } }
          }
        },
        {
          type: "text",
          props: {
            text: "Enter: Copy · Ctrl+K: More",
            style: { fontSize: 11, color: { light: "#9CA3AF", dark: "#6B7280" } }
          }
        }
      ]
    }
  )

  const tree: WoxViewTree = {
    version: 1,
    root: {
      type: "column",
      key: `account-preview-${account.id}`,
      props: { style: { padding: 14, gap: 12 } },
      children: rootChildren
    }
  }

  return {
    PreviewType: "woxview",
    PreviewData: JSON.stringify(tree),
    PreviewTags: [
      { Label: account.type === "steam" ? "Steam Guard" : account.type.toUpperCase(), Tooltip: "OTP type" },
      { Label: isHotp ? `Counter ${otp.counter}` : `${otp.remainingSeconds}s / ${otp.period}s`, Tooltip: "Lifetime" },
      { Label: account.algorithm, Tooltip: "HMAC Algorithm" }
    ]
  }
}

export function buildQrPreview(account: OtpAccount, qrSvg: string): WoxPreview {
  const tree: WoxViewTree = {
    version: 1,
    root: {
      type: "column",
      key: `qr-view-${account.id}`,
      props: { style: { padding: 16, gap: 12, alignItems: "center" } },
      children: [
        {
          type: "text",
          props: {
            text: `${account.issuer}${account.label ? ` — ${account.label}` : ""}`,
            style: { fontSize: 15, fontWeight: "bold", textAlign: "center" }
          }
        },
        {
          type: "column",
          props: {
            style: {
              padding: 12,
              borderRadius: 12,
              backgroundColor: "#FFFFFF",
              borderWidth: 1,
              borderColor: "#E5E7EB"
            }
          },
          children: [
            {
              type: "image",
              props: {
                source: { imageType: "svg", imageData: qrSvg },
                style: { width: 220, height: 220 },
                fit: "contain"
              }
            }
          ]
        },
        {
          type: "text",
          props: {
            text: "Scan with Aegis, 2FAS, Ente, Google Auth, Proton, or Bitwarden.",
            style: { fontSize: 11, textAlign: "center", color: { light: "#6B7280", dark: "#9CA3AF" } }
          }
        },
        {
          type: "badge",
          props: {
            text: "⚠ Keep this QR code private",
            style: {
              fontSize: 11,
              backgroundColor: { light: "#FEF2F2", dark: "#450A0A" },
              color: { light: "#B91C1C", dark: "#FCA5A5" }
            }
          }
        }
      ]
    }
  }

  return {
    PreviewType: "woxview",
    PreviewData: JSON.stringify(tree),
    PreviewTags: [{ Label: "QR Export", Tooltip: "Scan to transfer account" }]
  }
}

export function buildImportPreview(): WoxPreview {
  const list = SUPPORTED_IMPORT_APPS.map((app) => `- ${app}`).join("\n")
  return {
    PreviewType: "markdown",
    PreviewData: [
      "## Supported Authenticator Imports",
      "",
      "Auto-detected from either a **file path** or **pasted content**:",
      "",
      list,
      "",
      "### Tips",
      "- **Encrypted backups** (Aegis, 2FAS, andOTP, Wox) prompt for your backup password.",
      "- **Google Authenticator**: Export as QR codes on your phone, then run `totp scan` to capture them directly off your screen!",
      "- **Duplicates** are skipped automatically based on secret & OTP parameters."
    ].join("\n"),
    PreviewTags: [{ Label: "11 formats", Tooltip: "Supported import formats" }]
  }
}

export function buildExportPreview(accountCount: number, isEncrypted: boolean): WoxPreview {
  return {
    PreviewType: "markdown",
    PreviewData: [
      "## Export Vault",
      "",
      `Ready to export **${accountCount}** account${accountCount === 1 ? "" : "s"}.`,
      "",
      "| Format | Best for | Encrypted |",
      "|---|---|---|",
      "| **Wox Encrypted** (`.woxtotp.json`) | Safe backups (AES-256-GCM + scrypt) | ✅ Yes |",
      "| **Aegis JSON** | Mobile apps (Aegis, Ente, 2FAS) | ❌ Plaintext |",
      "| **otpauth:// List** (`.txt`) | Universal import (Bitwarden, Proton, KeePassXC) | ❌ Plaintext |",
      "| **CSV** | Spreadsheets / password managers | ❌ Plaintext |",
      "",
      `Vault status: **${isEncrypted ? "Master Password Enabled" : "Unencrypted"}**`
    ].join("\n"),
    PreviewTags: [{ Label: `${accountCount} accounts`, Tooltip: "Total accounts in vault" }]
  }
}

export function buildSecurityPreview(isEncrypted: boolean, vaultPath: string, accountCount: number): WoxPreview {
  return {
    PreviewType: "markdown",
    PreviewData: [
      "## Vault Security",
      "",
      `- **Encryption**: ${isEncrypted ? "🔒 AES-256-GCM + scrypt (N=32768, r=8, p=1)" : "🔓 Not encrypted (set a Master Password!)"}`,
      `- **Accounts**: ${accountCount}`,
      `- **Storage**: \`${vaultPath}\``,
      "- **Clipboard Protection**: Safe auto-clear via Wox clipboard revision checks",
      "- **Network Activity**: None (100% offline, zero telemetry)"
    ].join("\n"),
    PreviewTags: [{ Label: isEncrypted ? "Encrypted" : "Unencrypted", Tooltip: "Vault protection status" }]
  }
}
