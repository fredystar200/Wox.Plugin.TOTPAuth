import type { WoxImage } from "@wox-launcher/wox-plugin"

const BRAND_COLORS: Record<string, string> = {
  github: "#24292F",
  google: "#4285F4",
  microsoft: "#0078D4",
  apple: "#1D1D1F",
  amazon: "#FF9900",
  aws: "#FF9900",
  discord: "#5865F2",
  steam: "#1B2838",
  cloudflare: "#F38020",
  gitlab: "#FC6D26",
  dropbox: "#0061FF",
  slack: "#4A154B",
  twitter: "#1DA1F2",
  x: "#111827",
  reddit: "#FF4500",
  facebook: "#1877F2",
  meta: "#0668E1",
  instagram: "#E1306C",
  linkedin: "#0A66C2",
  twitch: "#9146FF",
  stripe: "#635BFF",
  paypal: "#003087",
  coinbase: "#0052FF",
  binance: "#F0B90B",
  kraken: "#5741D9",
  proton: "#6D4AFF",
  bitwarden: "#175DDC",
  openai: "#10A37F",
  anthropic: "#D97757",
  vercel: "#111827",
  netlify: "#00C7B7",
  digitalocean: "#0080FF",
  npm: "#CB3837",
  docker: "#2496ED",
  notion: "#1F2937",
  figma: "#A259FF",
  linear: "#5E6AD2",
  atlassian: "#0052CC",
  jira: "#0052CC",
  epic: "#2F2D2E",
  nintendo: "#E60012",
  playstation: "#003087",
  xbox: "#107C10",
  adobe: "#FF0000",
  shopify: "#95BF47",
  tailscale: "#242424",
  synology: "#0067E6"
}

const FALLBACK_PALETTE = [
  "#2563EB",
  "#7C3AED",
  "#DB2777",
  "#059669",
  "#D97706",
  "#0891B2",
  "#4F46E5",
  "#DC2626",
  "#0D9488",
  "#65A30D"
]

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;")
}

function pickBrandColor(issuer: string): string {
  const lower = issuer.toLowerCase().trim()
  for (const [key, color] of Object.entries(BRAND_COLORS)) {
    if (lower === key || lower.startsWith(`${key} `) || lower.includes(key)) {
      return color
    }
  }
  let hash = 0
  for (let i = 0; i < lower.length; i++) {
    hash = (hash * 31 + lower.charCodeAt(i)) >>> 0
  }
  return FALLBACK_PALETTE[hash % FALLBACK_PALETTE.length]
}

function pickMonogram(issuer: string): string {
  const clean = issuer.trim()
  if (!clean) return "?"
  const parts = clean.split(/[\s\-_.]+/).filter(Boolean)
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase()
  }
  return clean.slice(0, 2).toUpperCase()
}

export function svgImage(svg: string): WoxImage {
  return { ImageType: "svg", ImageData: svg }
}

const issuerIconCache = new Map<string, WoxImage>()

export function getIssuerIcon(issuer: string, isFavorite = false): WoxImage {
  const key = `${issuer.toLowerCase()}|${isFavorite ? "1" : "0"}`
  const cached = issuerIconCache.get(key)
  if (cached) return cached

  const color = pickBrandColor(issuer)
  const text = escapeXml(pickMonogram(issuer))
  const fontSize = text.length === 1 ? 26 : 21
  const star = isFavorite
    ? `<circle cx="52" cy="12" r="9" fill="#F59E0B" stroke="#FFFFFF" stroke-width="2"/><path d="M52 6.8l1.6 3.2 3.5.5-2.5 2.5.6 3.5-3.2-1.7-3.2 1.7.6-3.5-2.5-2.5 3.5-.5z" fill="#FFFFFF"/>`
    : ""

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <rect x="4" y="4" width="56" height="56" rx="14" fill="${color}"/>
  <text x="32" y="39" text-anchor="middle" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="${fontSize}" font-weight="700" fill="#FFFFFF" letter-spacing="0.5">${text}</text>
  ${star}
</svg>`
  const img = svgImage(svg)
  if (issuerIconCache.size > 200) {
    issuerIconCache.clear()
  }
  issuerIconCache.set(key, img)
  return img
}

function makeActionIcon(bg: string, innerPath: string): WoxImage {
  return svgImage(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">
      <rect x="2" y="2" width="44" height="44" rx="12" fill="${bg}"/>
      ${innerPath}
    </svg>`
  )
}

export const ACTION_ICONS = {
  app: makeActionIcon(
    "#2563EB",
    `<path d="M24 10l12 5v9c0 8.5-5.2 14.8-12 17-6.8-2.2-12-8.5-12-17v-9l12-5z" fill="none" stroke="#fff" stroke-width="3" stroke-linejoin="round"/><rect x="20" y="23" width="8" height="7" rx="2" fill="#fff"/><path d="M21 23v-3a3 3 0 0 1 6 0v3" fill="none" stroke="#fff" stroke-width="2.2"/>`
  ),
  add: makeActionIcon("#10B981", `<path d="M24 14v20M14 24h20" stroke="#fff" stroke-width="3.5" stroke-linecap="round"/>`),
  scan: makeActionIcon(
    "#6366F1",
    `<path d="M13 19v-4a2 2 0 0 1 2-2h4M29 13h4a2 2 0 0 1 2 2v4M35 29v4a2 2 0 0 1-2 2h-4M19 35h-4a2 2 0 0 1-2-2v-4" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/><rect x="19" y="19" width="10" height="10" rx="2" fill="#fff" opacity="0.9"/>`
  ),
  import: makeActionIcon(
    "#0EA5E9",
    `<path d="M24 13v16m0 0l-6-6m6 6l6-6M14 34h20" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`
  ),
  export: makeActionIcon(
    "#8B5CF6",
    `<path d="M24 29V13m0 0l-6 6m6-6l6 6M14 34h20" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`
  ),
  lock: makeActionIcon(
    "#F59E0B",
    `<rect x="14" y="21" width="20" height="15" rx="4" fill="#fff"/><path d="M18 21v-4a6 6 0 0 1 12 0v4" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/><circle cx="24" cy="28" r="2.2" fill="#F59E0B"/>`
  ),
  unlock: makeActionIcon(
    "#10B981",
    `<rect x="14" y="21" width="20" height="15" rx="4" fill="#fff"/><path d="M18 21v-4a6 6 0 0 1 11.4-2.5" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/><circle cx="24" cy="28" r="2.2" fill="#10B981"/>`
  ),
  shield: makeActionIcon(
    "#3B82F6",
    `<path d="M24 11l11 4.5v8.5c0 7.6-4.7 13.1-11 15-6.3-1.9-11-7.4-11-15v-8.5L24 11z" fill="#fff" opacity="0.95"/><path d="M19.5 24l3 3 6.5-6.5" fill="none" stroke="#3B82F6" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`
  ),
  qr: makeActionIcon(
    "#334155",
    `<rect x="13" y="13" width="9" height="9" rx="1.5" fill="#fff"/><rect x="26" y="13" width="9" height="9" rx="1.5" fill="#fff"/><rect x="13" y="26" width="9" height="9" rx="1.5" fill="#fff"/><rect x="26" y="26" width="4" height="4" fill="#fff"/><rect x="31" y="31" width="4" height="4" fill="#fff"/>`
  ),
  copy: { ImageType: "emoji", ImageData: "📋" } as WoxImage,
  paste: { ImageType: "emoji", ImageData: "⌨️" } as WoxImage,
  star: { ImageType: "emoji", ImageData: "⭐" } as WoxImage,
  edit: { ImageType: "emoji", ImageData: "✏️" } as WoxImage,
  trash: { ImageType: "emoji", ImageData: "🗑️" } as WoxImage,
  key: { ImageType: "emoji", ImageData: "🔑" } as WoxImage,
  next: { ImageType: "emoji", ImageData: "⏭️" } as WoxImage,
  info: makeActionIcon("#64748B", `<circle cx="24" cy="17" r="2.5" fill="#fff"/><path d="M24 23v11" stroke="#fff" stroke-width="3.5" stroke-linecap="round"/>`)
}
