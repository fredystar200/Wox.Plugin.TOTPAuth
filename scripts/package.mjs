import { execFileSync } from "node:child_process"
import { existsSync, rmSync } from "node:fs"
import { join } from "node:path"

const root = process.cwd()
const pluginDir = join(root, "dist", "plugin")
const outFile = join(root, "dist", "Wox.Plugin.TOTPAuth.wox")

if (!existsSync(pluginDir)) {
  throw new Error("dist/plugin does not exist. Run npm run build first.")
}

if (existsSync(outFile)) {
  rmSync(outFile, { force: true })
}

if (process.platform === "win32") {
  // Use Python zipfile or .NET ZipFile with explicit forward slashes for cross-platform Wox compatibility
  const pyScript = [
    "import os, zipfile",
    `src = r'''${pluginDir}'''`,
    `dst = r'''${outFile}'''`,
    "with zipfile.ZipFile(dst, 'w', compression=zipfile.ZIP_DEFLATED) as zf:",
    "    for dirpath, _, filenames in os.walk(src):",
    "        for fn in sorted(filenames):",
    "            full = os.path.join(dirpath, fn)",
    "            rel = os.path.relpath(full, src).replace(os.sep, '/')",
    "            zf.write(full, rel)"
  ].join("\n")
  execFileSync("python", ["-c", pyScript], { stdio: "inherit" })
} else {
  execFileSync("zip", ["-r", outFile, "."], { cwd: pluginDir, stdio: "inherit" })
}

console.log(`Packaged: ${outFile}`)
