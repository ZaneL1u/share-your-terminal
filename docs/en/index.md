---
layout: home

hero:
  name: Share Your Terminal
  text: Hand your terminal to someone you trust, for one session
  tagline: Remote terminal assistance in pure Go. The person who needs help pastes one line and says yes; the helper connects with plain ssh -J. The inner SSH session is end-to-end encrypted, and stopping the process revokes access.
  image:
    src: /logo.svg
    alt: Share Your Terminal
  actions:
    - theme: brand
      text: Get started
      link: /en/guide/getting-started
    - theme: alt
      text: Playground
      link: /en/playground
    - theme: alt
      text: GitHub
      link: https://github.com/ZaneL1u/share-your-terminal

features:
  - title: One line, consent first
    details: irm …/win | iex on Windows, curl …/mac | sh on macOS and Linux. A security notice is always shown first; Enter accepts, while Esc, q, Ctrl-C, EOF or a missing terminal refuse.
    link: /en/usage/consent
    linkText: Local consent
  - title: Helpers use standard SSH
    details: The helper pastes the ssh -J line shown on screen; scp and sftp work too. No client to install, just a public key registered on the platform.
    link: /en/usage/ssh
    linkText: Helper access
  - title: End-to-end encrypted, nothing retained
    details: The platform forwards encrypted payloads and the routing metadata it needs. It stores no private keys, commands, output, file contents, access logs or session history.
    link: /en/security/model
    linkText: Security model
  - title: Help you can watch
    details: The person being helped sees a dark full-screen view of every connection, command, output and file transfer, with this session's traffic and latency.
    link: /en/usage/tui
    linkText: Target terminal UI
  - title: Stop any time, nothing left behind
    details: Ctrl-C or closing the window disconnects immediately. No session lifetime, idle expiry, autostart entry or installed service.
    link: /en/usage/start
    linkText: Starting and stopping
  - title: Self-hosted platform
    details: share-your-terminal-server runs in Docker with a light single-admin web UI for registering helper public keys. Run it on a small dedicated server.
    link: /en/guide/deployment
    linkText: Deployment
---

## How it works

```text
Person being helped                Platform                               Helper
┌──────────────┐  WSS register    ┌───────────────────────────┐ SSH gateway ┌──────────────┐
│ Target       │ ───────────────▶ │ forwards encrypted bytes  │ ◀────────── │ ssh -J …     │
│ consent + TUI│ ◀─────────────── │ stores helper public keys │             │ scp / sftp   │
└──────────────┘   inner SSH is end-to-end encrypted (opaque to the platform) └──────────────┘
```

1. **The operator** (once) deploys `share-your-terminal-server` and registers the team's SSH public keys in the admin UI.
2. **Each helper** (once) adds the platform's two `known_hosts` lines.
3. **The person being helped** (every time) pastes one line, accepts the security notice, and sends the helper the `ssh -J <domain> share-your-terminal-…` line shown on screen.

## Limits to know up front

- The platform is the trust root for who may connect. If it is compromised, an attacker can register their own key and join sessions, so run it on a dedicated server. See the [security model](security/model.md).
- A helper can operate the computer with the current account's rights (run programs, read and change the files that account can reach) and gains no extra administrator rights. Only send the line to a support person you contacted yourself.
- The project is at an early version (0.1.x); interfaces and deployment may still change. Releases are on [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases), and the server has a [one-command Docker deployment](guide/deployment.md#one-command-docker-deployment-recommended). Version history and what each version was verified on are in the [changelog](changelog.md).

Want to see it first? The [playground](playground.md) replays frames produced by the real rendering code with synthetic data. It connects to nothing.
