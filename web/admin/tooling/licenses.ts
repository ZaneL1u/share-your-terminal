// Third-party license collection (research R7). Writes
// third-party-licenses.json listing the npm packages whose code actually
// ends up in the shipped bundle:
//   - JavaScript: every node_modules package with rendered code in an output
//     chunk;
//   - CSS: the bare-specifier @import packages of the entry stylesheet, which
//     Tailwind inlines into the single CSS file.
// Each entry has the package name, version, license identifier and full
// license text. Entries are sorted and no timestamps or absolute paths are
// written, so the file is reproducible.
import { readdirSync, readFileSync } from "node:fs"
import path from "node:path"
import type { Plugin } from "vite"

export const licensesName = "third-party-licenses.json"

interface PackageLicense {
  name: string
  version: string
  license: string
  license_text: string
}

const marker = "/node_modules/"
const licenseFile = /^(licen[cs]e|copying)(\.(md|txt|markdown))?$/i

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

/** Package directory of a resolved module id, or null for project code. */
function packageDir(id: string): string | null {
  const clean = id.replace(/^\0/, "").split("?")[0].split(path.sep).join("/")
  const at = clean.lastIndexOf(marker)
  if (at < 0) return null
  const rest = clean.slice(at + marker.length).split("/")
  const segments = rest[0].startsWith("@") ? 2 : 1
  if (rest.length <= segments) return null
  return clean.slice(0, at + marker.length) + rest.slice(0, segments).join("/")
}

function readLicense(dir: string): PackageLicense {
  const meta = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8")) as {
    name?: string
    version?: string
    license?: string | { type?: string }
  }
  const license = typeof meta.license === "string" ? meta.license : meta.license?.type
  if (!meta.name || !meta.version || !license) {
    throw new Error(`third-party licenses: incomplete package.json in ${path.basename(dir)}`)
  }
  const files = readdirSync(dir).filter((name) => licenseFile.test(name)).sort(compare)
  if (files.length === 0) {
    throw new Error(`third-party licenses: no license file in ${meta.name}@${meta.version}`)
  }
  const text = files
    .map((name) => readFileSync(path.join(dir, name), "utf8").replace(/\r\n?/g, "\n"))
    .join("\n")
  return { name: meta.name, version: meta.version, license, license_text: text }
}

/** Packages imported with a bare specifier from the entry stylesheet. */
function cssPackages(cssFile: string, resolveFrom: string): string[] {
  const css = readFileSync(cssFile, "utf8")
  const dirs: string[] = []
  for (const match of css.matchAll(/@import\s+["']([^"']+)["']/g)) {
    const spec = match[1]
    if (spec.startsWith(".") || spec.startsWith("/")) continue
    const parts = spec.split("/")
    const name = spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0]
    dirs.push(path.join(resolveFrom, "node_modules", ...name.split("/")))
  }
  return dirs
}

export function licensesPlugin(options: { entryCss: string; nodeModulesRoot: string }): Plugin {
  return {
    name: "syt-admin-third-party-licenses",
    apply: "build",
    enforce: "post",
    // Runs after Vite's CSS plugin has emitted the single stylesheet.
    generateBundle: {
      order: "post",
      handler(_output, bundle) {
        const dirs = new Set<string>()
        let hasCss = false
        for (const item of Object.values(bundle)) {
          if (item.type === "asset") {
            if (item.fileName.endsWith(".css")) hasCss = true
            continue
          }
          for (const [id, info] of Object.entries(item.modules)) {
            if (info.renderedLength <= 0) continue
            const dir = packageDir(id)
            if (dir) dirs.add(dir)
          }
        }
        if (hasCss) {
          for (const dir of cssPackages(options.entryCss, options.nodeModulesRoot)) dirs.add(dir)
        }
        const byKey = new Map<string, PackageLicense>()
        for (const dir of dirs) {
          const entry = readLicense(dir)
          byKey.set(`${entry.name}@${entry.version}`, entry)
        }
        const packages = [...byKey.values()].sort(
          (a, b) => compare(a.name, b.name) || compare(a.version, b.version)
        )
        this.emitFile({
          type: "asset",
          fileName: licensesName,
          source: `${JSON.stringify({ schema_version: 1, packages }, null, 2)}\n`,
        })
      },
    },
  }
}
