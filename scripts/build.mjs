import esbuild from "esbuild"
import { copyFileSync, mkdirSync, rmSync } from "node:fs"
import { join } from "node:path"

const root = process.cwd()
const distDir = join(root, "dist")
const pluginOutDir = join(distDir, "plugin")

rmSync(distDir, { recursive: true, force: true })
mkdirSync(pluginOutDir, { recursive: true })

await esbuild.build({
  entryPoints: [join(root, "src/index.ts")],
  bundle: true,
  platform: "node",
  target: "node20",
  format: "cjs",
  outfile: join(pluginOutDir, "index.js"),
  sourcemap: false,
  minify: true,
  legalComments: "none",
  logLevel: "info"
})

copyFileSync(join(root, "plugin.json"), join(pluginOutDir, "plugin.json"))
mkdirSync(join(pluginOutDir, "images"), { recursive: true })
copyFileSync(join(root, "images", "app.svg"), join(pluginOutDir, "images", "app.svg"))

await esbuild.build({
  entryPoints: [join(root, "tests/run.ts")],
  bundle: true,
  platform: "node",
  target: "node20",
  format: "cjs",
  outfile: join(distDir, "tests.cjs"),
  sourcemap: "inline",
  logLevel: "info"
})

console.log("Build completed successfully.")
