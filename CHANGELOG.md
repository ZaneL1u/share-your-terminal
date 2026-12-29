# Changelog

All notable changes to Share Your Terminal are documented here. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html); while the major version is 0, minor versions may change behaviour.

Use `share-your-terminal version` or `share-your-terminal-server --version` to check the installed version.

## [Unreleased]

## 0.1.9 - 2026-12-29

This release includes publisher-signed client manifests. Optional OS code signing and notarization are not included.

### Changed

- The terminal, consent screen, launchers and documentation use Share Your Terminal. The commands are now `share-your-terminal` and `share-your-terminal-server`. Local builds include compatibility aliases. Existing configuration variables and signed client archives remain supported.
- New SSH commands use `share-your-terminal-<id>`. Helpers upgrading from a previous version should refresh the platform's two known_hosts lines once and extend any SSH Host rules to cover the new prefix. Both names refer to the same session.

### Fixed

- The host help and launcher comments now reflect the initial YES selection in the consent prompt.

### Added

- The Windows `/win` launcher now shows startup stages, download progress, retries and verified cache hits in interactive terminals.

## 0.1.8 - 2026-12-26

### Fixed

- The Commands panel now keeps interactive shell echoes together across reads, including split UTF-8 characters and CRLF. It shows prompts immediately and handles common single-line redraws and backspaces without changing SSH traffic.
- Each terminal keeps its own unfinished line. Scrolling, search and expansion follow displayed lines even when multiple sessions produce output at once.

## 0.1.7 - 2026-12-13

The target now shows when it is still preparing the SSH command. This release also includes admin dashboard improvements and security updates. Client manifests use publisher signatures. Optional OS code signing and notarization are not included.

### Added

- Expand admin session rows to inspect channel status and exact byte totals. Lists now support attention-first and traffic sorting, with 20 sessions per page. Login and password errors appear by the input, and authorization text fields show character counts.

- The admin dashboard now groups disconnected sessions and online sessions with unknown channel counts under 需关注. Search sessions or helper keys alongside status filters, compare traffic shares on wide screens and see unsaved platform settings.

- CodeQL code scanning for Go, TypeScript and the GitHub Actions workflows on every pull request, on `main` and weekly; `main` is protected by required checks. Dependabot security updates and secret scanning with push protection are enabled.

### Changed

- Simplified the Chinese admin navigation, session summary and forms. The sidebar now shows just the sign-out action at the bottom. Session and privacy details are available under 会话与隐私 below the session list. Search accepts both macOS and darwin.

### Fixed

- The target terminal now waits for the full SSH command before announcing “Waiting for helper” and starting the timer. It distinguishes a pending session ID from a pending or failed gateway lookup and hides copy hints until a command is available.

- The admin dashboard shows when data last arrived and disables manual refresh while paused. Pausing keeps the last reported classification without flagging every session for attention.

- On the hosted Intel macOS runner the 1 GiB two-way SFTP transfer runs in its own step with a 20-minute limit; inside the race suite it could push the integration package past its 10-minute budget.

### Security

- Build with Go 1.26.12 for the net/http fixes in GO-2026-7049, GO-2026-7051 and GO-2026-7052. Update github.com/pkg/sftp to v1.13.13 for GO-2026-7077.

## 0.1.6 - 2026-12-09

Frozen with the production publisher identity (`candidate verify --production` passed; optional OS code signing not applied). First release published on GitHub Releases and `ghcr.io/zanel1u/share-your-terminal`, with the one-command Docker deployment.

### Added

- One-command Docker deployment in `deploy/docker`: `install.sh` downloads a release's Compose file, Caddyfile and signed client release, verifies them against `SHA256SUMS`, the pinned publisher key and every manifest signature, and starts `init`, `server` and `caddy` (automatic HTTPS as the single trusted proxy). Re-running it upgrades in place.
- `syt-server admin init` generates all three platform infrastructure keys (gateway host, routing-ticket signing and host CA) and accepts `--public-url`, `--http-listen`, `--ssh-listen`, `--ssh-advertise-host`, `--ssh-advertise-port`, `--tls-mode`, `--trusted-proxy` and `--release-directory`; `--if-absent` leaves an existing configuration untouched. A new deployment no longer needs hand-generated keys.
- Releases are published on GitHub Releases (client archives with signed manifests, the publisher key, server binaries, OCI image archives, SBOM, provenance, licenses and `SHA256SUMS`) and the server image on `ghcr.io/zanel1u/share-your-terminal`, with `scripts/release/publish.sh`.

### Fixed

- Headless hosts (`--show-tui=false`) write the helper's `ssh -J` line to stdout before any `SHARING`/`CONNECTED` status line on stderr; the status waits until the line is out. A stderr connected to a full pipe used to block before the line was printed, so the user never received it.
- Relay admission no longer races when the admission-rate hook is installed while the gateway already serves; the hook is read and set under the service lock.
- Hosted CI declares the host capabilities each runner lacks (`SYT_HOSTED_CI_WITHOUT`): tests needing a Linux Docker daemon or a clean product PATH are reported as not run there and run on the runner that has them. Windows runs the suite from Windows PowerShell 5.1 with the runner's PowerShell 7 pinned as the native test profile.
- Test fixes found on hosted runners: the consent pseudo-terminal test no longer hangs on Linux (each `File.Fd` call reset the master to blocking mode), the OpenSSH test helper honours a caller's deadline so the 1 GiB download is not cut at 60 seconds, the minimal-Linux container test pulls its image before comparing stderr, and native evidence fixtures are written with the current user as owner.
- On hosted Windows the native fixtures accept the runner's pinned PowerShell 7 version (`SYT_P05_PS7_VERSION`, default 7.6.6 for native hosts), the Windows PTY capture tests write their CJK marker with UTF-8 console output, and the C# diagnostics helper gets 90 seconds and reports its output if it exits early.

## 0.1.5 - 2026-12-08

Frozen with the production publisher identity from `main` 1e2635e (`candidate verify --production` passed; optional OS code signing not applied). It brings the redesigned consent card and target view below to the one-line launchers.

### Security

- Build with Go 1.26.11, which fixes the `net/http` server crash GO-2026-6859 (Go 1.26.10 was affected). The Docker build image is pinned to the matching `golang:1.26.11-alpine` digest.

### Added

- Consent card with the mascot Domo, a pixel turtle carrying a terminal: the card lists the operator's authorization sentence, what the helper can and cannot do, and the Allow/Deny choice; refusing pulls the turtle into its shell. Terminals without VT output, `TERM=dumb`, `NO_COLOR`, unknown size or too little room keep the plain prompt. Key handling, the YES-first default and every refusal path are unchanged.
- Target view waiting page: Domo and the connection command are centred until a helper connects.
- Target view activity page in rounded, btop-style panels (session, network graph, connection command, commands, files); small terminals keep a compact single-column layout.
- Copy the connection command by clicking it or pressing `C` (system clipboard tool, falling back to one OSC 52 request). `E` now toggles expand-all.
- Every target page and the consent card end with a footer linking the open-source repository.
- Bilingual documentation site (Simplified Chinese and English) built with VitePress, with a GitHub Pages deployment workflow and an in-browser playground that replays frames from the real rendering code with synthetic data.
- Open-source project files: English and Chinese READMEs, this changelog, contributing guide, code of conduct, security policy, support guide, issue forms, pull request template, code owners and Dependabot configuration.

### Changed

- File rows show absolute paths elided in the middle; settled file operations stop spinning.
- Only changed rows are redrawn, inside synchronized-output pairs, so animation does not flicker.

### Fixed

- Writes to a non-blocking tty retry `EAGAIN` for up to 3 seconds; a first consent frame larger than the tty buffer used to refuse consent.
- The Unix terminal read wakes on the context deadline, so escape waits and animation frames are no longer stretched to 100 ms.
- Documentation no longer describes the consent prompt as defaulting to No.
- The hosted Windows PS7 proof no longer expects the `public-cli-uint32` case and a second PS5 version line that only existed for the connection modes removed in P09.
- The release candidate tooling makes the current user the owner of the files it creates (`controller.ProtectNewFile`). Under an elevated Windows token new files were owned by the Administrators group, so the tooling refused its own handoff files.
- Tests that need protected local files write them with `controller.WritePrivate`, and the bootstrap tests drop the PowerShell 7 `PSModulePath` before starting Windows PowerShell 5.1, so the full suite passes on hosted Windows runners.
- The CI Go jobs get 60 minutes; the full race suite exceeded the previous 20-minute limit on hosted Linux and macOS runners.
- Documentation brought up to date on the admin UI technology, the configuration reference, SFTP support and P09 transfer acceptance.

## 0.1.4 - 2026-12-06

### Fixed

- Bootstrap no longer rejects users over parent-directory permissions. Windows launches failed with `bootstrap unsafe ancestor ACL` when any directory above `%LOCALAPPDATA%` granted write access to another principal, which is common after reinstalls, with profiles on non-system drives or after vendor tools change permissions. Windows and macOS/Linux launchers no longer check owners and modes of parent directories or pin parent handles; the signed manifest and the SHA-256 check of the opened binary are unchanged.
- An unusable cache root falls back to a one-off private run, and a damaged cached copy is replaced by a fresh download instead of failing on every launch.

## 0.1.3 - 2026-12-04

### Changed

- Redesigned target view: title bar with a worded connection badge, a red-brown stop label, interface text that follows the local language (Chinese or English), one status row for traffic with human units, per-direction sparklines and relay latency, and readable activity rows.
- Loss counters are shown only when non-zero.

### Fixed

- Mouse clicks landed two rows off once the connection command was shown above the panes.

## 0.1.2 - 2026-12-04

### Fixed

- `syt` exited with `INVALID_CONFIG` as soon as an operator authorization sentence was configured, because `--notice-zh`/`--notice-en` were passed to the configuration layer.

## 0.1.1 - 2026-12-04 [YANKED]

Superseded by 0.1.2: with an authorization sentence configured, the client exited with `INVALID_CONFIG`.

### Changed

- The consent prompt is a short security notice: who is being authorized, that the helper can operate the computer as the current account without administrator rights, keep the window open, Ctrl-C or closing ends it, and the permission lasts for this session only.
- YES is listed first and initially selected (user decision 2026-12-04, replacing the earlier default No). Esc, q, Ctrl-C, EOF and a missing terminal still refuse.

### Added

- Per-language authorization sentence configured in the admin UI (`launch.notice_zh`, `launch.notice_en`; one line, at most 200 characters, applied without restart). Launchers pass it to `syt` as base64url `--notice-zh`/`--notice-en`, and `syt` re-validates it.

## 0.1.0 - 2026-12-04

First version frozen with the production publisher identity (`candidate verify --production` passed; optional OS code signing not applied).

### Added

- One-line launchers for Windows PowerShell (`irm https://<domain>/win | iex`) and macOS/Linux (`curl -fsSL https://<domain>/mac | sh`) that verify a publisher-signed manifest and the binary's SHA-256 before running it, with a per-user verified binary cache.
- `syt host`: consent-gated target registration, end-to-end encrypted inner SSH server with exec, interactive PTY shells (ConPTY on Windows), SFTP and SCP, and a dark local TUI showing connections, commands, output, file transfers and this session's traffic.
- `syt-server`: relay and SSH gateway for helpers using standard `ssh -J`, `scp` and `sftp` with public keys registered on the platform; light single-admin web UI (React, shadcn on Base UI, Tailwind CSS v4, embedded with `go:embed`) with password re-entry for every key change and optional TOTP; Dockerfile and Compose files for building and running the platform locally.
- Bilingual (Chinese/English) safety warning; Chinese is shown when either the terminal locale or the OS UI language is Chinese.
- The POSIX launcher lists missing Linux dependencies with the install command for the distribution before touching the cache.

### Changed

- OS code signing (Authenticode, Developer ID and notarization) is optional; the publisher-signed manifest remains the trust root.

## Development history before 0.1.0

The product was built in ten specification phases with private development candidates `0.1.0-private.1` to `0.1.0-private.8`, signed by a test publisher. None of them was a public release.

- **P01 – engineering and configuration foundation**: single Go module, configuration schema with strict unknown-field rejection, product error codes, lifecycle owners, bounded budgets, cross-build tooling.
- **P02 – end-to-end identity and relay**: target and platform identities, signed routing, relay admission limits.
- **P03 – cross-platform SSH execution**: exec and PTY sessions on Windows, macOS and Linux with exact stdout/stderr/exit status and process cleanup.
- **P04 – SFTP and local activity events**: file transfer and the activity store behind the target view.
- **P05 – consent, bootstrap and cache**: local consent selector, signed one-line launchers, verified binary cache and cleanup.
- **P06 – Go TUI and session metrics**: the target view and per-session traffic counted at one byte boundary every 2 seconds.
- **P07 – single-admin web UI and Docker**: admin authentication, CSRF and cookie protections, container deployment without logs or session content.
- **P08 – integrated security, native acceptance and candidate release**: frozen candidates, production publisher gate, native macOS and Windows acceptance (`0.1.0-private.6` and `0.1.0-private.7`, November 2026).
- **P09 – fixed helper keys and standard SSH**: helpers connect with `ssh -J` using keys registered on the platform; `syt connect` and connection bundles were removed (`0.1.0-private.8`, November 2026).
- **P10 – admin web UI rewrite**: React, shadcn (Base UI) and Tailwind CSS v4 with the same admin API.

[Unreleased]: https://github.com/ZaneL1u/share-your-terminal/commits/main
