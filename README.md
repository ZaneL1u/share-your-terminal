<p align="center">
  <img src="docs/public/logo.svg" width="96" height="96" alt="Share Your Terminal logo">
</p>

<h1 align="center">Share Your Terminal</h1>

<p align="center">
  Temporary, consent-based remote terminal assistance in pure Go.<br>
  One line to share, standard <code>ssh -J</code> to help, end-to-end encrypted, stopped whenever you want.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/ZaneL1u/share-your-terminal?sort=semver"></a>
  <a href="go.mod"><img alt="Go 1.26.12" src="https://img.shields.io/badge/go-1.26.12-00ADD8.svg?logo=go&logoColor=white"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/verify.yml"><img alt="Verify" src="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/verify.yml/badge.svg"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/pages.yml"><img alt="Docs" src="https://github.com/ZaneL1u/share-your-terminal/actions/workflows/pages.yml/badge.svg"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> ·
  <a href="https://zanel1u.github.io/share-your-terminal/en/">Documentation</a> ·
  <a href="https://zanel1u.github.io/share-your-terminal/en/playground">Playground</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

Someone needs help with their computer. They paste one line into a terminal, read a short security notice and press Enter. Their screen then shows a single `ssh -J …` line, which they send to you. You connect with your own OpenSSH client, using a public key your team registered on a self-hosted platform. While you work, they watch every connection, command and file transfer in a full-screen terminal view, and pressing Ctrl-C ends it at once.

The platform in the middle never sees inside the session: the inner SSH connection is end-to-end encrypted, and the platform stores helper public keys only — no private keys, commands, output, file contents, access logs or session history.

## Contents

- [How it works](#how-it-works)
- [Features](#features)
- [Quick start](#quick-start)
- [Security and privacy](#security-and-privacy)
- [Project status](#project-status)
- [Documentation](#documentation)
- [Building from source](#building-from-source)
- [Contributing](#contributing)
- [License](#license)

## How it works

```text
Person being helped              Platform                               Helper
┌──────────────┐  WSS register  ┌───────────────────────────┐ SSH gateway ┌──────────────┐
│ Target       │ ─────────────▶ │ forwards encrypted bytes  │ ◀────────── │ ssh -J …     │
│ consent + TUI│ ◀───────────── │ stores helper public keys │             │ scp / sftp   │
└──────────────┘    inner SSH is end-to-end encrypted, opaque to the platform  └──────────────┘
```

There are three roles:

| Role | How often | What they do |
|---|---|---|
| Operator | once | Deploys `share-your-terminal-server` (Docker) and registers the team's SSH public keys in the admin web UI. |
| Helper | once | Adds the platform's two `known_hosts` lines; needs direct access to the platform's SSH gateway port. |
| Person being helped | every time | Pastes a one-line launcher, accepts the security notice, and sends the helper the line shown on screen. |

## Features

- **One-line launch, consent first.** The launcher verifies a publisher-signed manifest and the binary's SHA-256 before running it. A security notice is always shown; Enter accepts (YES is preselected), while Esc, `q`, Ctrl-C, EOF or a missing terminal refuse.
- **Helpers use plain OpenSSH.** `ssh`, `scp` and `sftp` with `-J`. Nothing to install on the helper side.
- **Real terminals on every OS.** Interactive PTY shells (ConPTY on Windows), exec with exact stdout/stderr/exit status, SFTP and SCP, on Windows, macOS and Linux.
- **Visible assistance.** A dark full-screen view lists connections, commands, output and transfers as they happen, plus this session's traffic every 2 seconds. Click the command or press `C` to copy it.
- **Bilingual.** Chinese is shown when either the terminal locale or the OS UI language is Chinese; English otherwise.
- **Nothing left behind.** No session lifetime, idle expiry, autostart entry or installed service; stopping the process revokes access. A per-user cache keeps verified release binaries only.
- **Self-hosted, small platform.** `share-your-terminal-server` ships a light single-admin web UI with password re-entry for every key change and optional TOTP, and runs read-only in Docker without container logs.

## Quick start

> There is no shared hosted platform: you run your own `share-your-terminal-server` (one command with Docker, below). Domains below are placeholders.

**Person being helped** — paste one line:

```powershell
irm https://relay.example/win | iex          # Windows PowerShell
```

```sh
curl -fsSL https://relay.example/mac | sh    # macOS / Linux
```

Accept the security notice, then send the helper the line the screen shows, for example:

```text
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

The line contains no secret: only keys registered on the platform can use it. Press Ctrl-C or close the window to stop.

**Helper** — once, trust the platform's host keys; then use the line you were sent:

```sh
curl -fsSL https://relay.example/ssh/known_hosts >> ~/.ssh/known_hosts
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa                 # interactive shell, or append a command
scp -J relay.example:2222 ./fix.patch share-your-terminal-k7m2p9x4qa:    # copy files
sftp -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

**Operator** — on a Linux server with Docker and a domain pointing at it, one command sets up the platform with automatic HTTPS ([details](deploy/docker/README.md)):

```sh
curl -fsSL https://raw.githubusercontent.com/ZaneL1u/share-your-terminal/main/deploy/docker/install.sh | sh -s -- --domain relay.example.com
```

The server image is `ghcr.io/zanel1u/share-your-terminal`; binaries, signed client manifests, SBOM and provenance are on [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases). Manual setup is in the [deployment guide](docs/en/guide/deployment.md).

Try the interface without installing anything in the [playground](https://zanel1u.github.io/share-your-terminal/en/playground): it replays frames rendered by the real code with synthetic data and connects to nothing.

## Security and privacy

- **What the platform keeps:** helper public keys, its own infrastructure keys and configuration, and the admin password hash. It forwards end-to-end encrypted session payloads and the routing metadata it needs.
- **What it never keeps:** private keys, connection grants, commands, output, file contents, access logs or session history.
- **Trust root:** the platform decides who may connect. If it is compromised, an attacker can register their own key and join sessions, or serve modified launchers. Run it on a small dedicated server and limit who can log in to it.
- **What a helper can do:** operate the computer with the current account's rights — run programs, read and change files that account can reach. They gain no extra administrator rights. Only share the line with a support person you contacted yourself.
- **Limits we state plainly:** activity shown from SSH/SFTP events is not a complete filesystem audit, and no tool can fully protect you from a malicious endpoint.

Read the full [security model](docs/en/security/model.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Project status

Share Your Terminal is at an early version (0.1.x, December 2026): the features above are implemented and used in practice, but interfaces and deployment may still change. Releases, with signed client manifests, are on [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases) and the server image on `ghcr.io/zanel1u/share-your-terminal`; see the [changelog](CHANGELOG.md).

| Platform | Status |
|---|---|
| macOS arm64 | Full native suite on `0.1.0-private.8`; real-device launch, connect and stop checks on each 0.1.x release |
| Windows 10 22H2 amd64 | Full native suite on `0.1.0-private.8` (administrator account); real-device checks on 0.1.x with a standard account; Windows 11 and PowerShell 7 not covered |
| Linux amd64 / arm64 | Cross-compiled, container tests; native target acceptance pending |
| macOS amd64, Windows arm64 | Cross-compiled only |

Code signing (Authenticode, Developer ID) is optional and not applied, so SmartScreen, Gatekeeper or antivirus tools may warn.

## Documentation

The documentation is available in [English](https://zanel1u.github.io/share-your-terminal/en/) and [简体中文](https://zanel1u.github.io/share-your-terminal/), and as Markdown in [`docs/`](docs/en/index.md).

- [Getting started](docs/en/guide/getting-started.md) · [Helper SSH access](docs/en/usage/ssh.md) · [Local consent](docs/en/usage/consent.md) · [Target terminal UI](docs/en/usage/tui.md)
- [Deployment](docs/en/guide/deployment.md) · [Platform configuration](docs/en/deployment/configuration.md) · [Admin UI](docs/en/deployment/admin.md) · [Troubleshooting](docs/en/guide/troubleshooting.md)
- [Architecture](docs/en/architecture.md) · [Development and contributing](docs/en/development/contributing.md) · [Security model](docs/en/security/model.md)

Protocol specifications, engineering standards and test evidence are written in Chinese only.

## Building from source

Go 1.26.12 (pinned in [go.mod](go.mod)) is the only product toolchain:

```sh
make build
./bin/share-your-terminal host --help
```

End users never need Go, Node or a system sshd. Node (22.12–26, 24 LTS recommended) is used only for the documentation site, browser tests and the admin web UI sources; the admin build is committed, so `go build` and `make verify` do not need Node.

```sh
make verify        # repository contract, gofmt, go vet, all Go tests (needs a Linux Docker daemon)
make race          # race detector
npm ci && npm run docs:dev -- --host 127.0.0.1
```

## Contributing

Contributions are welcome — bug reports, documentation, translations and code. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and please follow the [code of conduct](CODE_OF_CONDUCT.md). For questions, see [SUPPORT.md](SUPPORT.md).

## License

[MIT](LICENSE). Third-party components and their licenses are listed in the [third-party notices](docs/release/third-party-notices.md).

If Share Your Terminal helps you, a ⭐ on GitHub helps others find it.
