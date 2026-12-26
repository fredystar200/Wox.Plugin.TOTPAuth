<div align="center">

<img src="images/app.svg" alt="TOTP Authenticator Icon" width="96" height="96" />

# TOTP Authenticator for Wox Launcher

**A fast, 100% offline, cross-platform 2FA authenticator plugin for [Wox Launcher](https://www.woxlauncher.com/) (v2.5+).**

Live ticking countdowns · Encrypted AES-256-GCM vault · Screen QR scanner · Export QR codes · Import from 11+ authenticator apps

![Wox v2.5+](https://img.shields.io/badge/Wox-%3E%3D%202.5.0-2563EB?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-4F46E5?style=flat-square)
![Runtime](https://img.shields.io/badge/Runtime-Node.js-059669?style=flat-square)
![Offline](https://img.shields.io/badge/Privacy-100%25%20Offline-0F172A?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-64748B?style=flat-square)

</div>

---

## 📸 Screenshots

> _Add a screenshot of the plugin running inside Wox here (e.g. `images/screenshot.png`) — required when submitting to the Wox Plugin Store._

<!--
![TOTP Authenticator in Wox](images/screenshot.png)
-->

---

## ✨ Features

- **Full OTP Support**
  - **TOTP** (RFC 6238): `SHA1`, `SHA256`, `SHA512`, `4–10` digits, custom periods
  - **HOTP** (RFC 4226): counter-based with automatic counter increment on copy
  - **Steam Guard**: native 5-character Steam alphabet codes
- **Live Native UI**
  - 1-second updating countdown badges color-coded by urgency (`success` / `warning` / `danger`)
  - Native theme-aware `WoxView` preview card with progress bar, next-code preview, metadata badges, and notes
  - Deterministic brand-colored monogram icons for issuers (`GitHub`, `Google`, `AWS`, `Discord`, `Steam`, etc.)
  - Query refinement chips to **filter** (All / Favorites / TOTP / HOTP / Steam / custom groups) and **sort** (Smart / Name / Expiring Soon / Recently Added)
- **Built-in QR Scanner & Generator**
  - Scan any 2FA QR code — including **Google Authenticator** multi-account migration QR codes — directly off your screen (`totp scan`) or from a PNG image
  - Display a scannable SVG QR code preview or copy the QR PNG image to transfer any account back to your phone
- **Security First**
  - Optional master password encrypting the vault at rest with **scrypt** (`N=32768, r=8, p=1`) + **AES-256-GCM** (automatically removes any prior plaintext `vault.bak.json` when enabled)
  - Atomic disk writes with automatic `.bak` snapshot rotation (`vault.bak.json`)
  - Safe clipboard auto-clear using Wox's `GetClipboardRevision` + `CopyIfUnchanged` (never wipes something else you copied afterward)
  - Auto-lock timeout (configurable in Settings, default `15` min) & instant `totp lock`
  - Optional **Privacy Mode** to mask digits (`••• •••`) until explicitly revealed
  - Safe **Delete All TOTP Codes** option in `totp security` (requires checkbox + typing `DELETE` + master password when encrypted)
  - **Reset Vault** recovery (`totp reset`, also available directly on the locked screen if you forget your master password)
  - **100% offline** — zero network requests, zero telemetry, zero native runtime addons
- **Localized**: English (`en_US`), French (`fr_FR`), and Simplified Chinese (`zh_CN`)

> [!WARNING]
> **Important: Set up a Master Password right after installing!**
>
> By default, before a master password is configured, `vault.json` is stored in **plaintext** — anyone (or any app) with access to that file can read your 2FA secret keys immediately.
>
> Run **`totp security` → Set Master Password** and choose a **strong passphrase** to encrypt your vault at rest with **AES-256-GCM + scrypt**. When you export backups, prefer **Wox Encrypted Backup (`.woxtotp.json`)** — `Aegis JSON`, `otpauth:// .txt`, and `CSV` exports are plaintext.
>
> **Note:** If you ever forget your master password, it **cannot be recovered**. You can wipe the vault and start fresh using `totp reset` (or the *Reset Vault* option on the locked screen).

---

## 🚀 Installation

### From GitHub Releases (Recommended)
1. Download `Wox.Plugin.TOTPAuth.wox` from the [Releases](https://github.com/fredystar200/Wox.Plugin.TOTPAuth/releases/latest) page.
2. **Double-click** the `.wox` file (or drag and drop it into Wox Launcher).
3. Confirm the installation prompt in Wox.

### From Wox Plugin Store
Once listed in the store, open Wox and run:
```text
wpm install TOTP Authenticator
```

### Manual Install
1. Download or build the plugin (`npm install && npm run build`).
2. Copy the contents of `dist/plugin/` into:
   - **Windows**: `%USERPROFILE%\.wox\wox-user\plugins\d4e8a91c-7b3f-4c26-9a51-2f8b0c6e7d42@1.0.0`
   - **macOS / Linux**: `~/.wox/wox-user/plugins/d4e8a91c-7b3f-4c26-9a51-2f8b0c6e7d42@1.0.0`
3. Restart Wox Launcher.

---

## ⌨️ Commands & Shortcuts

Trigger keywords: **`totp`**, **`2fa`**, **`otp`**

| Command | Description |
|---|---|
| `totp <query>` | Search accounts by issuer, email, group, or note and view live codes |
| `totp add` | Add an account manually or paste `otpauth://`, `steam://`, or `otpauth-migration://` URIs |
| `totp scan` | Capture a 2FA or Google Authenticator migration QR code from your screen or PNG file |
| `totp import` | Import from a backup file or pasted text (format is auto-detected) |
| `totp export` | Export vault as Encrypted JSON, Aegis JSON, `otpauth://` `.txt`, or CSV |
| `totp lock` | Lock the encrypted vault immediately |
| `totp security` | Set/change/remove master password, **delete all TOTP codes**, or open the vault folder |
| `totp reset` | Reset vault — permanently delete all TOTP codes & master password (use if forgotten) |

### Account Row Actions

| Shortcut | Action |
|---|---|
| `Enter` | Default action (Copy Code, Paste into Active Window, or both — configurable in Settings) |
| `Ctrl+Enter` | Secondary action (Paste / Copy) |
| `Ctrl+N` | Copy next code (or increment HOTP counter) |
| `Ctrl+Shift+Q` | Toggle scannable export QR code preview |
| `Ctrl+Shift+U` | Copy `otpauth://` URI |
| `Ctrl+Shift+S` | Copy raw Base32 secret key |
| `Ctrl+Shift+F` | Pin / Unpin favorite to top |
| `Ctrl+Shift+E` | Edit account details |
| `Ctrl+Shift+D` | Delete account (with confirmation) |
| `Ctrl+Shift+R` | Reveal / Hide code (when Privacy Mode is enabled) |

---

## 📥 Supported Import & Export Formats

### Imports (Auto-Detected)

| App / Format | Plaintext | Encrypted | Notes |
|---|---|---|---|
| **Google Authenticator** | `otpauth-migration://` | — | Screen QR scan (`totp scan`) or pasted URI (pure-TS protobuf decoder) |
| **Aegis Authenticator** | JSON | JSON (`scrypt` + `AES-256-GCM`) | Preserves groups, notes, favorites |
| **2FAS Authenticator** | `.2fas` JSON | `.2fas` (`PBKDF2` + `AES-256-GCM`) | Preserves groups & token types |
| **andOTP** | JSON | `.json.aes` (`PBKDF2` + `AES-256-GCM`) | Supports tags as groups |
| **FreeOTP / FreeOTP+** | JSON | — | Converts signed int8 byte-array secrets to Base32 |
| **Bitwarden / Vaultwarden** | JSON | — | Reads `items[].login.totp`, supports `otpauth://` & `steam://` |
| **Proton Authenticator** | JSON | — | Reads `entries[].content.uri` & notes |
| **Raivo OTP** | JSON | — | Standard JSON array export |
| **Ente Auth** | `.txt` (`otpauth://`) | Notice shown* | *Encrypted Ente exports use Argon2id — export plaintext or run `ente auth decrypt` first |
| **CSV** (Microsoft, 1Password, KeePassXC, Dashlane, LastPass, Generic) | `.csv` | — | Smart column header matching |
| **QR Code PNG Images** | `.png` | — | Decoded offline via `pngjs` + `jsqr` |
| **Wox TOTP Backup** | JSON | `.woxtotp.json` | Native plugin backup format |

Duplicates are automatically skipped based on the normalized secret and OTP parameters.

### Exports
- **Wox Encrypted Backup (`.woxtotp.json`)** — AES-256-GCM + scrypt (recommended)
- **Aegis-compatible JSON** — easy migration back to mobile apps
- **`otpauth://` URI list (`.txt`)** — universal import format
- **CSV** — spreadsheet / password manager compatible

---

## ⚙️ Settings

Open **Wox Settings → Plugins → TOTP Authenticator**:

| Setting | Default | Description |
|---|---|---|
| Default Enter action | Copy code | Choose `Copy`, `Paste into active window`, or `Copy and paste` |
| Group digits in display | Enabled | Displays `123 456` / `1234 5678` |
| Copy codes without spaces | Enabled | Always copies raw digits (`123456`) |
| Show next code in preview | Enabled | Shows the upcoming code in the preview pane |
| Privacy mode (mask codes) | Disabled | Masks codes as `••• •••` until revealed |
| Advance HOTP counter on copy | Enabled | Automatically increments HOTP counter after copy/paste |
| Auto-clear clipboard (seconds) | `30` | Safely clears copied code if unchanged (`0` disables) |
| Auto-lock vault (minutes) | `15` | Locks encrypted vault after inactivity (`0` disables) |

---

## 🛠️ Development

Requires **Node.js 20+**.

```bash
npm install
npm run typecheck   # Strict TypeScript check
npm run build       # Bundle single-file index.js + tests.cjs with esbuild
npm test            # Run RFC 4226/6238, importer, QR & vault encryption tests
npm run package     # Build dist/Wox.Plugin.TOTPAuth.wox
```

### Project Structure

```text
├── images/app.svg          # Plugin icon
├── plugin.json             # Wox v2.5 manifest, commands, settings & i18n
├── scripts/
│   ├── build.mjs           # esbuild bundler
│   └── package.mjs         # .wox archive packager (POSIX forward-slash entries)
├── src/
│   ├── index.ts            # Main Wox plugin class & UI actions
│   ├── otp.ts              # Base32, HOTP, TOTP, Steam Guard & otpauth:// codec
│   ├── qr.ts               # Pure-JS QR generator (SVG/PNG) & PNG decoder
│   ├── crypto.ts           # scrypt + AES-256-GCM encryption
│   ├── storage.ts          # VaultManager with atomic writes & backup rotation
│   ├── exporter.ts         # Encrypted, Aegis, otpauth:// & CSV exporters
│   ├── icons.ts            # Brand-colored SVG monogram & action icons
│   ├── preview.ts          # Native WoxView card, QR & markdown previews
│   ├── i18n.ts             # Translation helper
│   ├── types.ts            # Shared TypeScript interfaces
│   └── importers/
│       ├── index.ts        # Auto-detect dispatcher (file & text)
│       ├── apps.ts         # Aegis, 2FAS, andOTP, FreeOTP+, Bitwarden, Proton, Raivo
│       ├── csv.ts          # RFC 4180 CSV parser & smart column mapper
│       └── protobuf.ts     # Pure-TS Google Authenticator migration decoder
└── tests/run.ts            # Node test suite
```

---

## 👤 Author

**fredystar200**

## 📄 License

Distributed under the MIT License. Add a `LICENSE` file in your repository if you wish to publish under MIT.
