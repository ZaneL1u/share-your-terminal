# Development environment and contributing

The product is a single Go module, with entry points `cmd/syt` and `cmd/syt-server`; business code lives in `internal`. The standard library comes first, and OS adapters use file build constraints. Node never enters release binaries or product containers.

```sh
go version
node --version
npm --version
npm ci
make verify
make race
make cross
npm run docs:build
npm run docs:check-links
```

Go is 1.26.12. Node follows `engines` in `package.json` (`>=22.12.0 <27`); 24 LTS is recommended, and the observed development environment is 26.5.0. Playwright 1.64.1 uses the locked Chromium (revision 1248) by default, with Firefox revision 1555 optional. VitePress 2.0.0-alpha.20 is a development documentation dependency. This prerelease was chosen because, at implementation time, the lockfile of the stable 1.6.4 contained three development-dependency advisories, while the exact lockfile audit of this alpha was zero; the exact lock and the build/link gates limit upgrade risk. This is an audit and compatibility trade-off in tool selection, not a long-term security promise about a prerelease; every upgrade must be re-audited and re-accepted. It does not affect the Go runtime.

Development compatibility this time covered real browsers, documentation builds and link checks on Node 24.22.0 and 26.5.0; the coordinator's current SDK uses Node 24.18.1, and the final task checks also run independently in that environment. Observed build warnings include the sshconfig syntax highlighting fallback and a documentation chunk size suggestion; they do not represent runtime dependencies of the Go product.

`make verify` covers source, formatting, vet, all default Go tests and the P01 gate. The default Go tests are not only distribution contracts: `TestP07ContainerLifecycle` in `tests/integration` always builds and runs a real container and needs a working **Linux Docker daemon** (the `OS/Arch` in the Server section of `docker version` must be `linux/...`); without a daemon the test fails rather than being skipped. Candidate builds, native host acceptance, real browsers and real runs longer than 24 hours each still need their own explicit commands, and the default tests do not start them. Only `npm run test:browser` explicitly starts a real browser. The P08 harness explains the independent stages and the fail-closed rules.

For documentation development you can run `npm run docs:dev -- --host 127.0.0.1`, which binds only to loopback and does not expose the development server. Generated directories are ignored; package.json, package-lock.json and test sources must stay tracked. The admin UI build output `internal/admin/assets/dist/` is an exception and must be committed.

For complex changes, update the native spec/plan/tasks and responsibilities first; keep commits focused. Follow the [coding standards (Chinese)](../../engineering/standards.md), do not describe test candidates as official releases, and do not modify tool versions in historical evidence.

## Admin UI frontend

The source of the admin UI embedded in `share-your-terminal-server` is in `web/admin/`. It is built with React, shadcn (the Base UI variant), Tailwind CSS v4 and Vite; the build output is committed to `internal/admin/assets/dist/` and embedded with `go:embed`. Node is only needed on a development machine when changing this frontend; `go build`, the Dockerfile, the release candidate toolchain and `make verify` do not need Node, and neither release binaries nor product containers contain Node. The rationale is in [ADR-0002 (Chinese)](../../decisions/0002-admin-web-ui-react.md) and constitution 2.1.0.

```sh
npm ci
npm run admin:dev
npm run admin:build
npm run admin:check
```

- `admin:dev`: Vite development server, bound only to 127.0.0.1, with a development mock API covering all of `/api/*`; the data is synthetic and lives only in memory. It is only for iterating on the UI and cannot replace verification against the real API; the mock API does not enter the build output, and Go tests scan the output to confirm this.
- `admin:build`: first runs TypeScript type checking, then builds into `internal/admin/assets/dist/`, also writing `build-manifest.json` (source digest and per-file output digests) and `third-party-licenses.json` (the npm packages actually bundled, with full license texts). Run it after changing the source and commit the output together with the source.
- `admin:check`: rebuilds in a temporary directory and compares byte for byte with the committed output; fails when the output is stale or the build is not reproducible. It needs Node, so it is not part of `make verify`.
- `go run ./tools/checkrepo` in `make verify` does not use Node; it recomputes the source digest by the same rules (files under `web/admin/` plus the root `package.json` and `package-lock.json`) and checks the digest of every output file. When the source changed but the output was not rebuilt it reports `admin web assets are stale; run npm run admin:build`.
- `go test ./internal/admin/...` covers static asset routing and 404s, response headers, output scanning (no inline scripts or styles, `data:`, external resource references or mock API strings), manifest consistency and the size budget (JS and CSS together no more than 250 KiB after gzip).
- Browser end-to-end: `npm run test:browser`, Playwright Chromium by default; `SYT_TEST_BROWSER=firefox` switches to Firefox. See portable browser. A local P10 run is recorded in the P10 browser record.

When changing the UI, follow "P10 管理后台实现" (P10 admin UI implementation) in [DESIGN.md](../../../DESIGN.md): light only, system fonts, no CSP relaxation, no components that insert `<style>` at runtime, and the admin UI never shows session IDs, connection commands or routing identities. New bundled dependencies must be pinned to exact versions, and the build must be rerun to update the license inventory.

## Development machine prerequisites

- Go 1.26.12; `make race` on macOS/Linux uses the system C compiler.
- Linux Docker daemon: on macOS use Docker Desktop or OrbStack, on Linux install Docker Engine directly; first confirm with `docker version` that the Server `OS/Arch` is linux.
- `-race` on Windows needs cgo and a C compiler (for example llvm-mingw), with `CGO_ENABLED=1` and `CC`/`CXX` set; under the current acceptance rules, Windows runs `-race` only for unit test packages, and integration tests run without `-race`.
- Windows/macOS native acceptance hosts are declared in the Git-ignored `native-validation/hosts.json`; fields and validation are in native host profiles.
- Hosted CI (`.github/workflows/verify.yml`) runs the full race suite on Ubuntu, macOS and Windows. The container tests that need a Linux Docker daemon run on the Ubuntu runner only (first passed in hosted CI on 2026-12-08); macOS and Windows report them as not run, as declared in `SYT_HOSTED_CI_WITHOUT`. Coverage is listed on the verification page (Chinese).

These are all development dependencies. The Go client used by end users needs no Go, Node or Docker.

`docs:build` keeps VitePress's rejection of dead links. References to repository specifications, historical JSON or committed screenshots outside the site are explicitly marked as "仓库源文件" (repository source file) downloads; only referenced, Git-tracked, size-limited regular files are copied into the generated directory, and runtime state or credentials are never scanned. `docs:check-links` walks the actual links, assets and anchors of all generated HTML, and also checks the real nav/sidebar configuration and the digests of source file downloads; negative fixtures for a missing page, missing anchor, missing asset or broken navigation must be rejected.
