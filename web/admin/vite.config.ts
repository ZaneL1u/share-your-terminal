import path from "node:path"
import { fileURLToPath } from "node:url"

import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

import { buildManifestPlugin } from "./tooling/build-manifest.ts"
import { licensesPlugin } from "./tooling/licenses.ts"
import { mockApiPlugin } from "./tooling/dev-api.ts"

const adminDir = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(adminDir, "../..")

// Committed, go:embed'ed output (research R1). admin:check overrides outDir
// with a temporary directory and compares byte for byte.
const outDir = path.join(repoRoot, "internal/admin/assets/dist")

export default defineConfig({
  root: adminDir,
  base: "/",
  publicDir: false,
  envDir: false,
  cacheDir: path.join(repoRoot, "node_modules/.vite/admin"),
  resolve: {
    alias: { "@": path.join(adminDir, "src") },
  },
  plugins: [
    react(),
    tailwindcss(),
    mockApiPlugin(),
    licensesPlugin({ entryCss: path.join(adminDir, "src/index.css"), nodeModulesRoot: repoRoot }),
    buildManifestPlugin({ repoRoot, adminDir }),
  ],
  build: {
    outDir,
    emptyOutDir: true,
    assetsDir: "assets",
    // CSP: no data: URLs, no inline module preload polyfill, one CSS file.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    sourcemap: false,
    copyPublicDir: false,
    license: false,
    manifest: false,
    target: "es2022",
  },
  server: {
    host: "127.0.0.1",
    strictPort: false,
  },
})
