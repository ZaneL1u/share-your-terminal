// npm run admin:check: rebuild the admin frontend into a temporary directory
// and compare it byte for byte with the committed internal/admin/assets/dist.
// Fails when the committed output is stale or the build is not reproducible.
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"

import { build } from "vite"

const adminDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const repoRoot = path.resolve(adminDir, "../..")
const committed = path.join(repoRoot, "internal/admin/assets/dist")

function list(dir, rel = "", out = []) {
  for (const name of readdirSync(dir).sort()) {
    const abs = path.join(dir, name)
    const childRel = rel === "" ? name : `${rel}/${name}`
    if (statSync(abs).isDirectory()) list(abs, childRel, out)
    else out.push(childRel)
  }
  return out
}

const temp = mkdtempSync(path.join(os.tmpdir(), "syt-admin-check-"))
const fresh = path.join(temp, "dist")
let failures = []
try {
  await build({
    configFile: path.join(adminDir, "vite.config.ts"),
    logLevel: "warn",
    build: { outDir: fresh, emptyOutDir: true },
  })
  let expected = []
  try {
    expected = list(committed)
  } catch {
    failures.push("internal/admin/assets/dist is missing; run npm run admin:build")
  }
  const actual = list(fresh)
  const expectedSet = new Set(expected)
  const actualSet = new Set(actual)
  for (const rel of actual) {
    if (!expectedSet.has(rel)) failures.push(`missing from committed dist: ${rel}`)
  }
  for (const rel of expected) {
    if (!actualSet.has(rel)) failures.push(`stale file in committed dist: ${rel}`)
    else if (!readFileSync(path.join(committed, rel)).equals(readFileSync(path.join(fresh, rel)))) {
      failures.push(`content differs: ${rel}`)
    }
  }
  if (failures.length === 0) {
    console.log(`admin:check: committed dist matches a fresh build (${actual.length} files).`)
  }
} finally {
  rmSync(temp, { recursive: true, force: true })
}
if (failures.length !== 0) {
  for (const line of failures) console.error(`admin:check: ${line}`)
  console.error("admin:check: run npm run admin:build and commit internal/admin/assets/dist.")
  process.exitCode = 1
}
