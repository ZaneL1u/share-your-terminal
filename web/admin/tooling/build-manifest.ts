// Build manifest (research R4). It lets a Go check (no Node) detect that the
// admin frontend sources changed without rebuilding the committed dist.
//
// Source set, all paths repository-relative with "/" separators:
//   - package.json and package-lock.json at the repository root;
//   - every regular file below web/admin/, skipping any file or directory
//     whose name starts with "." and any directory named node_modules.
// Symbolic links inside web/admin/ are rejected.
//
// source.digest is SHA-256 over the UTF-8 text formed by one line per source
// file, in ascending byte order of path: "<sha256 hex>  <path>\n" (the same
// line format as sha256sum). artifacts lists every file in the output
// directory except build-manifest.json itself. No timestamps are recorded so
// identical inputs give a byte-identical manifest.
import { createHash } from "node:crypto"
import { lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"
import type { Plugin } from "vite"

export const manifestName = "build-manifest.json"

const sourceRule =
  "package.json, package-lock.json and every regular file under web/admin/ except names starting with '.' and node_modules directories; digest = sha256 of sorted lines '<sha256>  <path>\\n'"

interface FileDigest {
  path: string
  sha256: string
}

function sha256(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex")
}

function compare(a: string, b: string): number {
  // Paths are checked to be ASCII, so code unit order equals byte order.
  return a < b ? -1 : a > b ? 1 : 0
}

function checkPath(rel: string): string {
  if (!/^[\x21-\x7e]+$/.test(rel)) {
    throw new Error(`build manifest: path must be printable ASCII without spaces: ${JSON.stringify(rel)}`)
  }
  return rel
}

function walk(dir: string, rel: string, out: string[], skipHidden: boolean) {
  const names = readdirSync(dir).sort(compare)
  for (const name of names) {
    if (skipHidden && name.startsWith(".")) continue
    const abs = path.join(dir, name)
    const childRel = rel === "" ? name : `${rel}/${name}`
    const info = lstatSync(abs)
    if (info.isSymbolicLink()) {
      throw new Error(`build manifest: symbolic link not allowed: ${childRel}`)
    }
    if (info.isDirectory()) {
      if (skipHidden && name === "node_modules") continue
      walk(abs, childRel, out, skipHidden)
    } else if (info.isFile()) {
      out.push(checkPath(childRel))
    } else {
      throw new Error(`build manifest: unsupported file type: ${childRel}`)
    }
  }
}

/** Source files of the admin frontend, repository-relative and sorted. */
export function sourceFiles(repoRoot: string, adminDir: string): string[] {
  const adminRel = path.relative(repoRoot, adminDir).split(path.sep).join("/")
  const files: string[] = ["package.json", "package-lock.json"]
  walk(adminDir, adminRel, files, true)
  return files.sort(compare)
}

export function sourceDigest(repoRoot: string, adminDir: string) {
  const files: FileDigest[] = sourceFiles(repoRoot, adminDir).map((rel) => ({
    path: rel,
    sha256: sha256(readFileSync(path.join(repoRoot, ...rel.split("/")))),
  }))
  const digest = sha256(files.map((f) => `${f.sha256}  ${f.path}\n`).join(""))
  return { files, digest }
}

function artifactDigests(outDir: string) {
  const files: string[] = []
  walk(outDir, "", files, false)
  return files
    .filter((rel) => rel !== manifestName)
    .sort(compare)
    .map((rel) => {
      const data = readFileSync(path.join(outDir, ...rel.split("/")))
      return { path: rel, sha256: sha256(data), size: data.length }
    })
}

export function buildManifestPlugin(options: { repoRoot: string; adminDir: string }): Plugin {
  let outDir = ""
  return {
    name: "syt-admin-build-manifest",
    apply: "build",
    enforce: "post",
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir)
    },
    writeBundle: {
      order: "post",
      sequential: true,
      handler() {
        const source = sourceDigest(options.repoRoot, options.adminDir)
        const manifest = {
          schema_version: 1,
          source: {
            algorithm: "sha256",
            rule: sourceRule,
            digest: source.digest,
            files: source.files,
          },
          artifacts: artifactDigests(outDir),
        }
        writeFileSync(path.join(outDir, manifestName), `${JSON.stringify(manifest, null, 2)}\n`)
      },
    },
  }
}
