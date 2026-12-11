# Contributing to Share Your Terminal

**English** · [简体中文](CONTRIBUTING.zh-CN.md)

Thank you for helping. Bug reports, documentation fixes, translations, tests and code are all welcome. This guide explains how the project is organized and what a change needs before it can be merged.

By participating you agree to follow the [code of conduct](CODE_OF_CONDUCT.md). Security problems must not be reported in public issues — see [SECURITY.md](SECURITY.md).

## Ways to contribute

- **Report a bug** with the bug report form. Use synthetic data only.
- **Suggest a feature** with the feature request form. Describe the problem first; the solution can be discussed.
- **Improve the documentation.** User-facing pages exist in Chinese (`docs/`) and English (`docs/en/`). Fixing either language, or bringing the two back in sync, is a valuable contribution.
- **Fix an issue.** Comment on it first so work is not duplicated. Issues labelled `good first issue` are a good start.

For anything larger than a small fix, open an issue before writing code. Behaviour changes are agreed in an issue first (below), and some directions are ruled out by design (see [Ground rules](#ground-rules)).

## Ground rules

These are the project's design invariants. A change that breaks one of them will not be merged, however useful it looks.

- **No session content on the platform.** The platform must not persist or route through its management API any SSH private keys, connection grants, command output, file contents, access logs or session history. It only forwards end-to-end encrypted payloads and explicitly permitted routing metadata.
- **No hidden time limits.** Do not add a session lifetime, idle expiry or periodic re-authorization. Network failure detection and limits on unauthenticated handshakes are different things and are fine.
- **Consent stays visible.** The consent prompt is always shown unless a deliberate skip-consent launch (`--yes`) is used. YES is preselected; Esc, `q`, Ctrl-C, EOF and a missing terminal refuse. A skip-consent launch must not hide the process, create persistence or change a running session's consent.
- **The admin UI never shows connection material.** No connection commands, session IDs, routable identifiers or host identity material in the admin UI or API.
- **Honest claims.** Do not promise complete filesystem auditing, perfect zero residue or total protection against malicious endpoints. Cross-compilation is not native verification; a test you did not run did not pass.
- **No secrets anywhere.** Never put private credentials in URLs, logs, fixtures, screenshots or commits. Use `example.com` / `relay.example` and synthetic data.
- **Fixed visual identity.** The target TUI is dark; the admin web UI is light. Metrics refresh every 2 seconds and count only this assistance session.

## Development setup

| Tool | Version | Needed for |
|---|---|---|
| Go | 1.26.11 (from [go.mod](go.mod); the Makefile sets `GOTOOLCHAIN`) | everything |
| Docker with a **Linux** daemon | any recent | `make verify` — `TestP07ContainerLifecycle` builds and runs a real container and fails without it |
| C compiler | system default | `make race` on macOS/Linux; on Windows set `CGO_ENABLED=1` and `CC`/`CXX` (for example llvm-mingw) |
| Node.js | `>=22.12.0 <27` (24 LTS recommended) | documentation site, browser tests, admin web UI sources only |

Check that Docker reports a Linux server: `docker version` must show `OS/Arch: linux/...` under Server. On macOS, Docker Desktop or OrbStack works.

```sh
git clone https://github.com/ZaneL1u/share-your-terminal.git
cd share-your-terminal
make verify
```

Node is optional. The admin web UI build is committed under `internal/admin/assets/dist/`, so `go build` and `make verify` work without it.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/syt` | Target client (`syt host`, `syt cache clean`, `syt version`) |
| `cmd/syt-server` | Platform: relay, SSH gateway, admin UI, launchers |
| `cmd/design-preview` | Development-only design preview |
| `internal/` | All product code, one package per real boundary (`consent`, `tui`, `relay`, `sshserver`, `transfer`, `admin`, `bootstrap`, …) |
| `web/admin/` | Admin web UI sources (React, shadcn on Base UI, Tailwind CSS v4, Vite) |
| `scripts/` | Bootstrap launchers and release candidate tooling |
| `tools/` | Repository checks (`checkrepo`, `checktests`), cross-build, playground frame generator |
| `tests/` | Integration, contract, end-to-end, fuzz and native test suites |
| `deploy/` | Example configuration and Compose files |
| `docs/` | VitePress documentation site (`docs/en/` is the English locale) |

## Everyday commands

| Command | What it does |
|---|---|
| `make verify` | Repository contract, admin build freshness, gofmt, local Markdown links, `go vet`, all Go tests, P01 contract gate, `git diff --check` |
| `make race` | Go tests with the race detector |
| `make cross` | Cross-builds `syt` and `syt-server` for six targets into the ignored `dist/` |
| `make vuln` | `govulncheck` with a pinned version |
| `make docs` | Builds the documentation site and checks every generated link |
| `make browser-install`, `make browser` | Installs the pinned Playwright browser and runs the real admin UI browser test |
| `make playground` | Regenerates the playground frames from the real rendering code |
| `npm run docs:dev -- --host 127.0.0.1` | Live documentation server on loopback |

`make verify` is the baseline gate for every pull request. Run `make race` for concurrency changes, and the native suites described in [verification](docs/engineering/verification.md) for network, protocol, process or supply-chain changes on the affected platforms.

Hosted CI runs the full race suite on Ubuntu, macOS and Windows runners. Tests that need something a runner lacks (a Linux Docker daemon, a product PATH without development tools) are reported as not run there, never as passed; the workflow declares those gaps in `SYT_HOSTED_CI_WITHOUT` and the [verification](docs/engineering/verification.md) page lists who covers them instead.

## Making a change

1. **Fork and branch.** Create a topic branch from `main`. Keep each branch to one purpose.
2. **Agree on behaviour first.** For new behaviour or changed requirements, describe the problem, the user-visible behaviour and the privacy and security impact in an issue, and wait for a maintainer to agree on the direction before opening a large pull request. Bug fixes and documentation changes do not need this.
3. **Follow the coding standards** in [docs/engineering/standards.md](docs/engineering/standards.md): gofmt, small packages with real boundaries, errors wrapped with `%w` and free of sensitive data, bounded buffers and goroutines with clear owners, `context.Context` first, English Go doc comments.
4. **Test real behaviour.** Cover authentication boundaries, reverse-channel rejection, process cleanup and exact stdout/stderr/exit status where relevant. Use `t.TempDir`, `httptest`, injected clocks and synthetic data; do not guess timing with `sleep`.
5. **Update documentation in both languages.** If you change user-facing behaviour, update `docs/<page>.md` and `docs/en/<page>.md` in the same pull request. Protocol, engineering and test-evidence pages are Chinese only. If you cannot write one of the languages, say so in the pull request and a maintainer will follow up.
6. **Add a changelog entry** under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for anything a user or operator would notice.
7. **Run the gates** (`make verify`, plus `make docs` if you touched `docs/`) and note the results in the pull request.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) with a scope, written in the imperative mood:

```text
feat(relay): reject unknown destinations
fix(bootstrap): name missing Linux dependencies before touching the cache
docs(usage): describe the copy shortcut
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `release`, `spec`. Keep commits focused, explain *why* in the body, and never mix secrets or runtime state into a commit.

### Admin web UI

Sources live in `web/admin/`; the committed build in `internal/admin/assets/dist/` is embedded with `go:embed`. Only changes to `web/admin/`, the root `package.json` or `package-lock.json` need Node — all three count toward the source digest.

```sh
npm ci
npm run admin:dev     # loopback dev server with a synthetic in-memory mock API
npm run admin:build   # type-check, then build into internal/admin/assets/dist/
npm run admin:check   # rebuild in a temporary directory and compare byte for byte
```

After changing sources, run `npm run admin:build` and commit the build together with the sources; `make verify` fails with `admin web assets are stale` otherwise. Keep the UI light-only, keep the Content-Security-Policy strict, and pin new dependencies to exact versions. See [DESIGN.md](DESIGN.md).

### Documentation site

The site is VitePress (`docs/.vitepress/config.mjs`). Chinese is the root locale and English lives under `docs/en/` with the same file structure. Add new pages to the sidebar of both locales. `npm run docs:build` rejects dead links and `npm run docs:check-links` checks every generated page, anchor, navigation entry and source download. The site is deployed to GitHub Pages from `main` by `.github/workflows/pages.yml`.

## Pull requests

Fill in the pull request template. A reviewer will look for:

- the problem and the resulting behaviour;
- the issue it belongs to;
- the commands you actually ran, with results and environment (OS, architecture);
- privacy, protocol, compatibility and lifecycle implications;
- native platform limits and checks still pending;
- dependency, license and documentation impact.

Dependency updates come from Dependabot. `.github/workflows/dependabot.yml` rebuilds the committed admin UI for npm updates and turns on auto-merge for patch and minor updates, which then merge once every required check passes; an hourly sweep brings such pull requests up to date with `main` one at a time. Major updates and GitHub Actions updates wait for a maintainer. If an npm update pull request conflicts after the bot rebuilt it, comment `@dependabot recreate` on it.

`main` is protected: changes land through pull requests, and the Verify jobs (all three operating systems, cross-build, the Windows PowerShell jobs), the documentation and browser job and CodeQL (Go, TypeScript and the workflows) must pass first. History stays linear (squash merges).

Keep pull requests small enough to review. Maintainers may ask for changes, split a pull request, or decline a direction that conflicts with the ground rules. Merging a pull request never implies a release, a public download or a production deployment; those are separate maintainer decisions.

## Releases

Maintainers build frozen release candidates with `go run ./scripts/release candidate …`, verify them (`candidate verify --production` for the production publisher), run the native acceptance described in [docs/release/candidate.md](docs/release/candidate.md), record the result in the changelog, and publish the frozen candidate with `scripts/release/publish.sh CANDIDATE_DIR --image --latest` (GitHub Release, tag and the `ghcr.io/zanel1u/share-your-terminal` image). The publisher signing key never leaves the maintainer's machine, so releases are not built in hosted CI.

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE), the same license as the project.
