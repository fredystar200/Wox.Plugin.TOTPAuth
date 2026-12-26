import assert from "node:assert/strict"
import { createCipheriv, pbkdf2Sync, randomBytes, scryptSync } from "node:crypto"
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import test from "node:test"
import { PNG } from "pngjs"
import QRCode from "qrcode"
import { exportAccounts } from "../src/exporter"
import { importFromFile, importFromText } from "../src/importers"
import {
  buildOtpAuthUri,
  decodeBase32,
  encodeBase32,
  formatOtpCode,
  generateHotp,
  generateOtp,
  generateSteamCode,
  normalizeAccount,
  parseOtpAuthUri
} from "../src/otp"
import { decodeQrFromPngBuffer } from "../src/qr"
import { VaultManager } from "../src/storage"

function encodeVarint(value: number | bigint): Buffer {
  let v = BigInt(value)
  const out: number[] = []
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n))
    v >>= 7n
  }
  out.push(Number(v))
  return Buffer.from(out)
}

function pbFieldBytes(fieldNum: number, data: Buffer): Buffer {
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(data.length), data])
}

function pbFieldVarint(fieldNum: number, value: number | bigint): Buffer {
  return Buffer.concat([encodeVarint((fieldNum << 3) | 0), encodeVarint(value)])
}

test("Base32 encode/decode round-trip & normalization", () => {
  const raw = Buffer.from("12345678901234567890", "ascii")
  const b32 = encodeBase32(raw)
  assert.equal(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
  assert.deepEqual(decodeBase32(b32), raw)
  // Handles spaces, lowercase, padding
  assert.deepEqual(decodeBase32("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq===="), raw)
})

test("RFC 4226 HOTP official test vectors", () => {
  const secret = encodeBase32(Buffer.from("12345678901234567890", "ascii"))
  const expected = [
    "755224",
    "287082",
    "359152",
    "969429",
    "338314",
    "254676",
    "287922",
    "162583",
    "399871",
    "520489"
  ]
  for (let i = 0; i < expected.length; i++) {
    assert.equal(generateHotp(secret, i, 6, "SHA1"), expected[i])
  }
})

test("RFC 6238 TOTP official test vectors (SHA1, SHA256, SHA512)", () => {
  const sha1Secret = encodeBase32(Buffer.from("12345678901234567890", "ascii"))
  const sha256Secret = encodeBase32(Buffer.from("12345678901234567890123456789012", "ascii"))
  const sha512Secret = encodeBase32(Buffer.from("1234567890123456789012345678901234567890123456789012345678901234", "ascii"))

  const vectors: [number, string, string, string][] = [
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"]
  ]

  for (const [timeSec, exp1, exp256, exp512] of vectors) {
    const step = Math.floor(timeSec / 30)
    assert.equal(generateHotp(sha1Secret, step, 8, "SHA1"), exp1)
    assert.equal(generateHotp(sha256Secret, step, 8, "SHA256"), exp256)
    assert.equal(generateHotp(sha512Secret, step, 8, "SHA512"), exp512)
  }
})

test("Steam Guard generates valid 5-char alphabet code", () => {
  const code = generateSteamCode("JBSWY3DPEHPK3PXP", 1700000000000, 30)
  assert.equal(code.length, 5)
  assert.match(code, /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/)
})

test("otpauth:// URI parse & build round-trip and formatting", () => {
  const parsed = parseOtpAuthUri(
    "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60"
  )
  assert.equal(parsed.issuer, "GitHub")
  assert.equal(parsed.label, "alice@example.com")
  assert.equal(parsed.algorithm, "SHA256")
  assert.equal(parsed.digits, 8)
  assert.equal(parsed.period, 60)

  const acc = normalizeAccount(parsed)
  const rebuilt = parseOtpAuthUri(buildOtpAuthUri(acc))
  assert.equal(rebuilt.secret, acc.secret)
  assert.equal(rebuilt.issuer, acc.issuer)
  assert.equal(rebuilt.label, acc.label)
  assert.equal(rebuilt.algorithm, acc.algorithm)
  assert.equal(rebuilt.digits, acc.digits)
  assert.equal(rebuilt.period, acc.period)

  assert.equal(formatOtpCode("123456", true, false), "123 456")
  assert.equal(formatOtpCode("12345678", true, false), "1234 5678")
  assert.equal(formatOtpCode("123456", true, true), "••• •••")

  const steam = parseOtpAuthUri("steam://JBSWY3DPEHPK3PXP")
  assert.equal(steam.type, "steam")
  assert.equal(steam.digits, 5)

  const otp = generateOtp(acc, 1700000000000)
  assert.equal(otp.code.length, 8)
  assert.ok(otp.nextCode && otp.nextCode.length === 8)
})

test("Google Authenticator otpauth-migration:// protobuf import", () => {
  const secret1 = Buffer.from("12345678901234567890", "ascii")
  const secret2 = Buffer.from("abcdefghij", "ascii")

  const param1 = Buffer.concat([
    pbFieldBytes(1, secret1),
    pbFieldBytes(2, Buffer.from("GitHub:dev@example.com", "utf8")),
    pbFieldBytes(3, Buffer.from("GitHub", "utf8")),
    pbFieldVarint(4, 2), // SHA256
    pbFieldVarint(5, 2), // 8 digits
    pbFieldVarint(6, 2) // TOTP
  ])
  const param2 = Buffer.concat([
    pbFieldBytes(1, secret2),
    pbFieldBytes(2, Buffer.from("Legacy:ops", "utf8")),
    pbFieldVarint(6, 1), // HOTP
    pbFieldVarint(7, 42)
  ])
  const payload = Buffer.concat([pbFieldBytes(1, param1), pbFieldBytes(1, param2)])
  const uri = `otpauth-migration://offline?data=${encodeURIComponent(payload.toString("base64"))}`

  const res = importFromText(uri)
  assert.equal(res.format, "Google Authenticator Migration")
  assert.equal(res.accounts.length, 2)
  assert.equal(res.accounts[0].issuer, "GitHub")
  assert.equal(res.accounts[0].label, "dev@example.com")
  assert.equal(res.accounts[0].algorithm, "SHA256")
  assert.equal(res.accounts[0].digits, 8)
  assert.equal(res.accounts[1].issuer, "Legacy")
  assert.equal(res.accounts[1].type, "hotp")
  assert.equal(res.accounts[1].counter, 42)
})

test("Aegis plain & encrypted JSON import", () => {
  const innerDb = {
    version: 3,
    groups: [{ uuid: "g1", name: "Work" }],
    entries: [
      {
        type: "totp",
        name: "bob@corp.com",
        issuer: "AWS",
        note: "prod account",
        favorite: true,
        groups: ["g1"],
        info: { secret: "JBSWY3DPEHPK3PXP", algo: "SHA1", digits: 6, period: 30 }
      }
    ]
  }
  const plainAegis = JSON.stringify({ version: 1, header: { slots: null, params: null }, db: innerDb })
  const plainRes = importFromText(plainAegis)
  assert.equal(plainRes.accounts.length, 1)
  assert.equal(plainRes.accounts[0].issuer, "AWS")
  assert.equal(plainRes.accounts[0].group, "Work")
  assert.equal(plainRes.accounts[0].favorite, true)

  // Construct encrypted Aegis vault
  const password = "aegis-test-password"
  const masterKey = randomBytes(32)
  const dbNonce = randomBytes(12)
  const dbCipher = createCipheriv("aes-256-gcm", masterKey, dbNonce)
  const dbEnc = Buffer.concat([dbCipher.update(JSON.stringify(innerDb), "utf8"), dbCipher.final()])
  const dbTag = dbCipher.getAuthTag()

  const salt = randomBytes(32)
  const slotKey = scryptSync(password, salt, 32, { N: 1024, r: 8, p: 1 })
  const slotNonce = randomBytes(12)
  const slotCipher = createCipheriv("aes-256-gcm", slotKey, slotNonce)
  const slotEnc = Buffer.concat([slotCipher.update(masterKey), slotCipher.final()])
  const slotTag = slotCipher.getAuthTag()

  const encAegis = JSON.stringify({
    version: 1,
    header: {
      slots: [
        {
          type: 1,
          n: 1024,
          r: 8,
          p: 1,
          salt: salt.toString("hex"),
          key: slotEnc.toString("hex"),
          key_params: { nonce: slotNonce.toString("hex"), tag: slotTag.toString("hex") }
        }
      ],
      params: { nonce: dbNonce.toString("hex"), tag: dbTag.toString("hex") }
    },
    db: dbEnc.toString("base64")
  })

  const needPw = importFromText(encAegis)
  assert.equal(needPw.requiresPassword, true)

  const encRes = importFromText(encAegis, password)
  assert.equal(encRes.format, "Aegis Authenticator (Encrypted)")
  assert.equal(encRes.accounts.length, 1)
  assert.equal(encRes.accounts[0].issuer, "AWS")
})

test("2FAS encrypted backup import", () => {
  const password = "2fas-password"
  const services = [
    {
      name: "Cloudflare",
      secret: "JBSWY3DPEHPK3PXP",
      groupId: "grp1",
      otp: { account: "admin@site.dev", digits: 6, period: 30, algorithm: "SHA1", tokenType: "TOTP" }
    }
  ]
  const salt = randomBytes(16)
  const iv = randomBytes(12)
  const key = pbkdf2Sync(password, salt, 10000, 32, "sha256")
  const cipher = createCipheriv("aes-256-gcm", key, iv)
  const ct = Buffer.concat([cipher.update(JSON.stringify(services), "utf8"), cipher.final()])
  const tag = cipher.getAuthTag()
  const servicesEncrypted = `${Buffer.concat([ct, tag]).toString("base64")}:${salt.toString("base64")}:${iv.toString("base64")}`

  const json = JSON.stringify({
    groups: [{ id: "grp1", name: "Infra" }],
    servicesEncrypted
  })

  assert.equal(importFromText(json).requiresPassword, true)
  const res = importFromText(json, password)
  assert.equal(res.format, "2FAS Authenticator (Encrypted)")
  assert.equal(res.accounts.length, 1)
  assert.equal(res.accounts[0].issuer, "Cloudflare")
  assert.equal(res.accounts[0].group, "Infra")
})

test("andOTP encrypted .json.aes import", () => {
  const dir = mkdtempSync(join(tmpdir(), "wox-totp-andotp-"))
  try {
    const file = join(dir, "backup.json.aes")
    const password = "andotp-password"
    const payload = JSON.stringify([
      {
        secret: "JBSWY3DPEHPK3PXP",
        issuer: "GitLab",
        label: "dev@gitlab.com",
        digits: 6,
        type: "TOTP",
        algorithm: "SHA1",
        period: 30,
        tags: ["Dev"]
      }
    ])
    const iterations = 10000
    const iterBuf = Buffer.alloc(4)
    iterBuf.writeUInt32BE(iterations, 0)
    const salt = randomBytes(12)
    const iv = randomBytes(12)
    const key = pbkdf2Sync(password, salt, iterations, 32, "sha1")
    const cipher = createCipheriv("aes-256-gcm", key, iv)
    const ct = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()])
    const tag = cipher.getAuthTag()
    writeFileSync(file, Buffer.concat([iterBuf, salt, iv, ct, tag]))

    assert.equal(importFromFile(file).requiresPassword, true)
    const res = importFromFile(file, password)
    assert.equal(res.format, "andOTP (Encrypted)")
    assert.equal(res.accounts.length, 1)
    assert.equal(res.accounts[0].issuer, "GitLab")
    assert.equal(res.accounts[0].group, "Dev")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("FreeOTP+, Bitwarden, Proton, Raivo, and CSV imports", () => {
  // FreeOTP+ signed int8 byte array
  const rawBytes = Buffer.from("Hello!\xde\xad\xbe\xef", "binary")
  const signedInts = [...rawBytes].map((b) => (b > 127 ? b - 256 : b))
  const freeOtp = JSON.stringify({
    tokens: [{ issuerExt: "Discord", label: "me#0001", secret: signedInts, algo: "SHA1", digits: 6, period: 30, type: "TOTP" }]
  })
  const freeRes = importFromText(freeOtp)
  assert.equal(freeRes.accounts[0].issuer, "Discord")
  assert.equal(freeRes.accounts[0].secret, encodeBase32(rawBytes))

  // Bitwarden
  const bw = JSON.stringify({
    folders: [{ id: "f1", name: "Gaming" }],
    items: [
      { name: "Steam", folderId: "f1", login: { username: "gamer", totp: "steam://JBSWY3DPEHPK3PXP" } },
      { name: "GitHub", login: { username: "octo", totp: "JBSWY3DPEHPK3PXP" } }
    ]
  })
  const bwRes = importFromText(bw)
  assert.equal(bwRes.accounts.length, 2)
  assert.equal(bwRes.accounts[0].type, "steam")
  assert.equal(bwRes.accounts[0].group, "Gaming")
  assert.equal(bwRes.accounts[1].issuer, "GitHub")

  // Proton Authenticator
  const proton = JSON.stringify({
    version: 1,
    entries: [
      {
        id: "1",
        content: {
          uri: "otpauth://totp/Proton:me@proton.me?secret=JBSWY3DPEHPK3PXP&issuer=Proton&digits=6&period=30",
          entry_type: "Totp",
          name: "me@proton.me"
        },
        note: "primary"
      }
    ]
  })
  const protonRes = importFromText(proton)
  assert.equal(protonRes.format, "Proton Authenticator")
  assert.equal(protonRes.accounts[0].note, "primary")

  // Raivo OTP
  const raivo = JSON.stringify([
    { kind: "TOTP", issuer: "Linear", account: "a@b.io", secret: "JBSWY3DPEHPK3PXP", timer: "30", digits: "6", algorithm: "SHA1" }
  ])
  const raivoRes = importFromText(raivo)
  assert.equal(raivoRes.format, "Raivo OTP")
  assert.equal(raivoRes.accounts[0].issuer, "Linear")

  // CSV
  const csv = [
    "issuer,account,secret,group,digits",
    'Stripe,"alice, work@co.com",JBSWY3DPEHPK3PXP,Finance,6'
  ].join("\n")
  const csvRes = importFromText(csv)
  assert.equal(csvRes.format, "CSV")
  assert.equal(csvRes.accounts[0].issuer, "Stripe")
  assert.equal(csvRes.accounts[0].label, "alice, work@co.com")
  assert.equal(csvRes.accounts[0].group, "Finance")
})

test("QR encode -> PNG decode round-trip", async () => {
  const uri = "otpauth://totp/Google:test%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=Google"
  const dataUrl = await QRCode.toDataURL(uri, { errorCorrectionLevel: "M", margin: 3, width: 320 })
  const pngBuf = Buffer.from(dataUrl.split(",")[1], "base64")
  // Sanity check valid PNG
  const parsedPng = PNG.sync.read(pngBuf)
  assert.ok(parsedPng.width > 100)

  const decoded = decodeQrFromPngBuffer(pngBuf)
  assert.equal(decoded, uri)
})

test("Vault encryption, locking, password change, export & import round-trip", () => {
  const dir = mkdtempSync(join(tmpdir(), "wox-totp-vault-"))
  try {
    const vm = new VaultManager()
    vm.initForTesting(dir)
    const acc = vm.addAccount({ issuer: "GitHub", label: "alice", secret: "JBSWY3DPEHPK3PXP", group: "Dev" })
    assert.equal(vm.listAccounts().length, 1)

    // Enable master password
    vm.setMasterPassword("super-secret-pass")
    assert.equal(vm.isEncrypted(), true)
    assert.equal(vm.isLocked(), false)

    // Verify file on disk does NOT contain raw secret AND no plaintext vault.bak.json remains
    const rawDisk = readFileSync(vm.getVaultPath(), "utf8")
    assert.ok(!rawDisk.includes("JBSWY3DPEHPK3PXP"))
    assert.ok(rawDisk.includes("wox-totp-encrypted"))
    assert.equal(existsSync(join(dir, "vault.bak.json")), false)

    // Reloading starts locked
    const vm2 = new VaultManager()
    vm2.initForTesting(dir)
    assert.equal(vm2.isLocked(), true)
    assert.equal(vm2.listAccounts().length, 0)
    assert.throws(() => vm2.unlock("wrong-password"))
    vm2.unlock("super-secret-pass")
    assert.equal(vm2.isLocked(), false)
    assert.equal(vm2.listAccounts()[0].id, acc.id)

    // Export encrypted, Aegis, otpauth, CSV
    const accounts = vm2.listAccounts()
    const encExp = exportAccounts(accounts, "wox-encrypted", "export-pw")
    assert.equal(importFromText(encExp, "export-pw").accounts.length, 1)

    const aegisExp = exportAccounts(accounts, "aegis-json")
    assert.equal(importFromText(aegisExp).accounts.length, 1)

    const uriExp = exportAccounts(accounts, "otpauth-txt")
    assert.equal(importFromText(uriExp).accounts.length, 1)

    const csvExp = exportAccounts(accounts, "csv")
    assert.equal(importFromText(csvExp).accounts.length, 1)

    // Deduplication
    const dupStats = vm2.importAccounts([{ issuer: "GitHub", label: "alice", secret: "JBSWY3DPEHPK3PXP" }], true)
    assert.equal(dupStats.added, 0)
    assert.equal(dupStats.skipped, 1)

    // Change & remove master password
    vm2.changeMasterPassword("super-secret-pass", "new-password-123")
    vm2.lock()
    assert.throws(() => vm2.unlock("super-secret-pass"))
    vm2.unlock("new-password-123")
    vm2.removeMasterPassword("new-password-123")
    assert.equal(vm2.isEncrypted(), false)
    assert.equal(vm2.listAccounts().length, 1)

    // Delete all accounts
    vm2.addAccount({ issuer: "Google", label: "bob@gmail.com", secret: "JBSWY3DPEHPK3PXP" })
    assert.equal(vm2.listAccounts().length, 2)
    assert.equal(vm2.deleteAllAccounts(), 2)
    assert.equal(vm2.listAccounts().length, 0)
    assert.equal(vm2.deleteAllAccounts(), 0)

    // Reset vault while locked (forgotten master password recovery)
    vm2.addAccount({ issuer: "AWS", label: "ops", secret: "JBSWY3DPEHPK3PXP" })
    vm2.setMasterPassword("forgotten-pw")
    vm2.addAccount({ issuer: "GitLab", label: "ops", secret: "JBSWY3DPEHPK3PXP" }) // rotates encrypted vault.bak.json
    assert.equal(existsSync(join(dir, "vault.bak.json")), true)
    vm2.lock()
    assert.equal(vm2.isLocked(), true)
    const resetRes = vm2.resetVault()
    assert.equal(resetRes.removedVault, true)
    assert.equal(resetRes.removedBackup, true)
    assert.equal(vm2.isEncrypted(), false)
    assert.equal(vm2.isLocked(), false)
    assert.equal(vm2.listAccounts().length, 0)
    assert.equal(existsSync(vm2.getVaultPath()), false)
    assert.equal(existsSync(join(dir, "vault.bak.json")), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
