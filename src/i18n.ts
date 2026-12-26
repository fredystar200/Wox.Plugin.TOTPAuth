import type { Context, PublicAPI } from "@wox-launcher/wox-plugin"

export async function t(
  api: PublicAPI,
  ctx: Context,
  key: string,
  fallback: string,
  vars?: Record<string, string | number>
): Promise<string> {
  let text = fallback
  try {
    const translated = await api.GetTranslation(ctx, key)
    if (translated && translated !== key) {
      text = translated
    }
  } catch {
    // Use English fallback
  }
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.replaceAll(`{${k}}`, String(v))
    }
  }
  return text
}
