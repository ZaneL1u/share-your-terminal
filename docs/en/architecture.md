# Architecture draft

Revised 2026-10-04. This document is an implementation design; whether a capability is complete is decided by test evidence. The authoritative requirements are in `specs/001-remote-assistance/spec.md`. The user has authorized a complete implementation and private GitHub delivery; the specific technical defaults have not each been confirmed by the user.

## 2026-11-05 P09 revision (current)

Helpers now use fixed public keys registered on the platform and connect with one standard line, `ssh -J HOST[:PORT] SESSION-ID`. `share-your-terminal connect`, connection bundles and helpers connecting over HTTPS/WSS are removed. The platform is the root of trust for "who can connect" and issues a non-expiring host certificate for each session. The `curl | sh` / `irm | iex` one-line launch is accepted under that root-of-trust decision, and a launch file with a pinned digest is kept as a stricter optional method (see the 010 spec; where older designs below conflict with this, this section takes precedence).

## Components and trust boundaries

```text
被控端 share-your-terminal host          协助方标准 OpenSSH
  本机授权 + TUI                          内层 SSH 客户端
  内嵌 SSH 服务                           平台登记的固定公钥
  本地命令/文件操作事件                    用平台主机证书校验被控端
          │                                      │
          │ WSS / 443 主动连接                    │ 标准 SSH ProxyJump
          ▼                                      ▼
                 平台
       HTTPS 后台 / 启动脚本 / 内存会话路由
       固定 SSH 网关端口，仅允许路由到在线被控会话
       持久化 config.toml；不终止内层 SSH、不记录日志
```

English reading of the diagram: on the left, the target `share-your-terminal host` (local authorization + TUI, embedded SSH server, local command/file operation events) connects out to the platform over WSS on port 443. On the right, the helper's standard OpenSSH (inner SSH client, fixed public key registered on the platform, verifies the target with the platform host certificate) connects through standard SSH ProxyJump. In the middle, the platform `share-your-terminal-server` provides the HTTPS admin UI, launch scripts and in-memory session routing, and a fixed SSH gateway port that only routes to online target sessions; it persists `config.toml`, does not terminate the inner SSH and keeps no logs.

The platform terminates the outer WSS and the jump-host SSH so that it can forward the inner byte stream. The two endpoints of the inner SSH must be the helper and the target; the platform has no target host private key, no helper private key and no inner session decryption key. "Two separately encrypted connections to the platform" must not be mislabeled as end-to-end encryption.

ProxyJump in the helper's standard OpenSSH can reuse a single gateway port, avoiding a public TCP port per session:

```sh
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

This line is shown only locally on the target, and the user sends it to the helper; the platform admin UI and admin API do not even provide a command template. After the helper adds the platform's two known_hosts lines once (`@cert-authority share-your-terminal-*,syt-*` and the gateway host public key), each session is verified with the host certificate issued by the platform, without confirming a fingerprint every time.

The gateway's direct-tcpip accepts only valid session identifiers and a fixed inner logical port; it never performs arbitrary DNS resolution or `Dial(userHost,userPort)` and does not act as a general-purpose proxy. The gateway rejects shell, exec, SFTP, agent, X11, reverse forwarding and other extra capabilities. The inner layer opens only shell, exec, SFTP, window resizing and defined signal requests, and rejects extra forwarding by default.

Outer registration/routing authorization and inner control authorization must be independent: having platform admin rights, a registration invitation or the ability to set up an outer tunnel does not mean being able to operate the target computer. Only registered and enabled helper public keys can connect, and the gateway and the target each check once. The platform's own SSH gateway key, host-certificate signing key, HTTPS certificate and routing ticket signing key are infrastructure identities and must be described separately from "user session private keys never enter the platform". The platform can sign certificates for any session ID and can register public keys, so a compromised platform can impersonate a target or connect to a session; this is the root of trust the user accepted.

Helpers must be able to reach the gateway SSH port directly. P09 removed the helper that connected over HTTPS/WSS (`/v1/controller` now returns 403), so networks that only allow HTTPS are not supported. Multiplexing SSH/TLS on port 443 is not used as an implicit deployment assumption.

## Keys

Since P09, every authorized launch of the target generates two kinds of Ed25519 key pairs that are never reused, and the helper uses their own long-term registered public key:

1. SSH host identity: the host private key is held only by the target process; the public key is submitted at registration, and the platform issues an OpenSSH host certificate whose principal is the session ID, with no expiry.
2. Route recovery identity: the public key goes into a platform-signed ticket, and the private key stays only in the target process's memory, used to prove possession in the challenge on new connections.

The per-session controller login key, controller gateway key and connection bundle have been removed. The target does not copy anything to the clipboard automatically; only when the user clicks the connection command in the local UI or presses C is that one-line connection command copied to the local clipboard. Personal SSH keys are not uploaded, not read, and do not need to be replaced.

It must be made clear that an SSH public key is protocol handshake material, and a platform that forwards SSH cannot guarantee that the public key bytes never passed through it on the network. The commitment should be limited to: holding no private keys/login secrets, not terminating the inner encryption, and not collecting session keys on the management plane.

Supply-chain boundary: a malicious platform that controls the download script/release channel can deliver a modified program. Transport encryption does not solve this. Release package signing, a pinned publisher identity and an independently verifiable download channel need their own design; downloading a script and a hash from the same tamperable server is not independent verification of authenticity.

## One-line launch and residue

Windows PowerShell and the macOS shell each get one command. The official command is generated by an independent trusted release note and contains the SHA256 of the immutable bootstrap script and the exact version. The command first downloads the script to a file, checks the pinned digest with the system hash tool, and then runs it. The trusted script carries an independent publisher public key, calls the system cryptography library to verify each target's manifest signature and the asset size/digest, and then runs the binary. A newly downloaded verifier must never be run first. Since P09 the platform also provides `curl -fsSL https://<domain>/mac | sh` and `irm https://<domain>/win | iex`: the scripts are generated by the platform, pin the platform address, publisher public key and version, and reuse the same manifest signature and asset digest verification chain. The integrity of the script itself depends on the platform's TLS, which is accepted under the user decision that "the platform is the root of trust".

The exact format and cold-start verification are in the P05 contract. No system verifier, rejection by enterprise policy and signature errors all fail closed; the user does not need to install Go/Node/extra signing tools. If the whole command comes from a compromised channel it still cannot prove itself; the independent trusted release note is the explicit root of trust. Test candidates use an isolated test publisher and do not pretend that the official domain or signing identity is configured.

A bare `curl relay.example` only prints an explanation page and the corresponding commands; it never automatically runs the local control program. On Windows, explicitly calling `curl.exe` can download, but the result should still be handed to PowerShell; sh cannot be assumed. The domain, path style, program arguments and experience are unified, and the two reliable bootstrap syntaxes are kept.

The bootstrapper detects OS/architecture, uses either a per-user version cache or an exclusive temporary directory depending on the mode, verifies size/digest/release signature, starts the agent under the standard account and waits for it to exit, then cleans up the session files. Cache mode keeps the verified program for reuse next time and never caches a session identity. See `client-experience.md` for details. Explicit HTTP(S) proxies and failure diagnostics are supported. A non-executable mount must produce a clear error or let the user specify an executable temporary directory; policy is never bypassed by elevation.

Linux/macOS read interactive input from `/dev/tty`; Windows gets input from the real console, and EOF from the download pipe must never be treated as consent. On Windows, a running EXE cannot be assumed to be deletable immediately, so PowerShell is started as the parent process and cleans up after it ends; no injection or special "fileless execution" techniques are used.

A normal exit cleans up this tool's files; crashes, power loss and files in use produce residue that can be reported. System auditing, antivirus caches, download records, command history, swap/dumps and changes made by remote commands are all outside what the tool can guarantee to remove. The lifetime of Go memory objects is also not the same as physical erasure of all copies in memory.

## Authorization and no time limits

- By default the zh-CN/en prompt follows the system UI language; `--lang` is supported, and unknown languages fall back to English. Left/Right arrow keys choose between YES/NO, with YES initially selected (user decision 2026-12-04, replacing the earlier default No), and Enter confirms.
- The wording explains that the controller can run programs and read/write/transfer data accessible to the current account, which may include credentials. The launcher itself does not elevate privileges.
- The platform can configure a skip-consent launch entry, and the generated instructions/arguments explicitly include `--yes`; the target process skips the prompt only when it receives that explicit launch choice, and authorization is never changed remotely while the session is running.
- Skip-consent and hidden running are separate; a non-TUI output can be chosen, but there is no hidden service, no start at boot and nothing that prevents the user from stopping.
- No maximum session duration, idle TTL, periodic reauthorization or scheduled rotation of login credentials. Only a new session started by a new process gets a new identity.
- Keepalives and unauthenticated handshake timeouts are used to detect broken links and to limit half-open connections; they do not cancel the authorization of a target process that is still alive.
- Network recovery can rebuild the outer connection. The same process keeps its host identity and session ID; if the original TCP/SSH stream is interrupted, the controller reconnects, and commands whose result is unknown are never replayed automatically.
- Recovery after a platform restart relies on a registration recovery ticket that can be verified at the routing layer, not on user SSH private keys. The ticket only allows reclaiming a specific session route and grants no inner login; route proof is independent of the inner identity. The ticket has no business expiry, and the signing key is stored in the platform configuration; active revocation is effective in the current process's memory. Permanent revocation across restarts would need additional persistent revocation state, and that guarantee cannot be invented at the same time as "no session persistence".
- After the target process exits, the keys and authorization cannot be recovered; even if an old route is maliciously reclaimed, the inner host identity pinned by the controller and the invalidated credentials must still prevent impersonation. A conflict when recovering a route must produce a clear error and must never silently hijack an existing connection.

## One-way control and the definition of full SSH

"The controller can operate the target, the target cannot operate the controller" is implemented as a capability boundary, not as data flowing in only one direction. Returning output and downloading files inherently need data to flow back.

- The controller is the inner SSH client and the target is the inner SSH server.
- The controller's SSH agent, X11, controller listening ports, clipboard and local RPC are not forwarded; server-initiated channels that are not allowed are rejected.
- The controller pulls files actively and chooses the save path itself. Since P09, writing to local disk is handled by the helper's OpenSSH `scp`/`sftp`, and the product guarantees that the target cannot open channels to the controller.
- The helper uses standard OpenSSH, and returned information is only data. AI agents must also treat remote text as untrusted content and must not take instructions in it as authorization for local operations.
- A custom TUI/result viewer filters dangerous control sequences such as OSC/DCS with bounded streaming parsing; raw-stream preserves bytes exactly and by default outputs only to a non-TTY. A native SSH PTY requires a verified terminal version/configuration with OSC52 clipboard and dangerous terminal integrations disabled; an arbitrary unverified terminal is not part of the safe profile. OSC52 is a normal feature and cannot be filed as a third-party vulnerability to escape acceptance. The three profiles are accepted separately by P06.
- "Full SSH" in this product explicitly means shell, exec, SFTP/modern SCP, concurrent channels, window size, exit status and cancellation. Extra arbitrary forwarding and agent/X11 are explicitly disabled capabilities, and the vague word "full" must not hide these exceptions.

## Local activity visualization

Dark terminal and light admin UI have been confirmed by the user. The user finally chose a Go-only implementation that prioritizes small size, with the TUI built on Go libraries (Bubble Tea/Lip Gloss suggested); the admin UI was first planned as Go-served pages only; since P10 it is written in React, shadcn (Base UI) and Tailwind CSS v4 and its build is embedded with `go:embed` (see [ADR-0002](../decisions/0002-admin-web-ui-react.md), Chinese). Node is used only on development machines to build the frontend and never ships in release binaries or the product container. Dependencies and real release sizes are to be measured during implementation. Commands on the left, files/transfers on the right; the bottom bar shows connection status, the coverage note and the stop shortcut.

- An `exec` request produces an event before it reaches the executor, and on completion is associated with the exact exit code and separate stdout/stderr. By default it is shown truncated to one line; Enter/mouse expands it, with expand/collapse all, horizontal scrolling, search and pausing auto-scroll.
- SFTP requests record operations such as stat/list/open/read/write/rename/delete through a central event layer, with handles, normalized paths, byte counts and results. Repeated chunked reads/writes are aggregated into one transfer. Direction is defined "relative to the target".
- PTY/ConPTY output of an interactive shell is shown as a terminal stream, without pretending that parsing line breaks can recover every command run. Optional shell integration is only a best-effort enhancement, not tamper-proof auditing.
- `python`, `cat`, program subprocesses and mmap file access inside a shell do not automatically go through SFTP; an ordinary file watcher cannot fully observe reads either. Implementing system-wide file-read auditing needs OS-specific capabilities, permissions and correlation rules on each system, which conflicts with the install-free, standard-user positioning.
- The TUI explicitly states "protocol operations are observable; file reads inside interactive programs are not fully audited". All operations are shown locally, and no content is forwarded to the platform admin pages.
- The in-memory ring buffer is limited by entry count, total bytes and per-item output. Truncation only affects the observation history, not real command output or file transfers. When the limit is reached, the number of evicted entries is shown. Do not give an unlimited-duration session an unlimited in-memory history.
- The PTY process uses the child process's own terminal, separate from the target user's TUI; remote terminal control characters must not break the local UI.

Any shell under a standard account can read and write that account's data and may affect monitoring programs running as the same account. This TUI is a transparency tool, not an unbypassable security isolation or forensics system.

## Platform account, configuration and no logs

A single-user admin; on first run a random password and an Argon2id digest with a random salt are generated. The initial password is held only in memory temporarily, and the deployer claims it once through a container-local admin command; it is never printed to the main process stdout (otherwise Docker would store it). The claim interface is protected by a container-local Unix socket/process permissions and cannot be a public HTTP interface.

The configuration has a `bootstrap_pending` state; if the service restarts before the initial password is claimed, a new one can be generated while still pending initialization. After it is claimed the plaintext cannot be recovered, and a new password can only be produced by the deployer's local reset command. This state is account configuration, not a user session record.

A manual password change uses a separate temporary `password_plaintext` input field: full parse/validation → compute digest → atomic write-back under a lock → remove the plaintext field → publish the new configuration. `password_hash` stores only the encoded digest, to avoid guessing from the string and mistaking a password for a digest. The directory must be writable and mounted as a directory; a single TOML file that cannot be replaced atomically cannot be mounted on its own. Editor backups of the temporary plaintext input are outside what the application controls automatically.

A refresh of a logged-in page can trigger a file change check; startup and explicit reload are also supported. Parse failures, write-back failures and permission errors keep the old configuration and show a status visible in the admin UI; a refresh never creates a new account or re-hashes a digest. Changing the password revokes admin logins but does not end target authorization. The ban on fixed session time limits applies to remote assistance, and a remote time limit must not be smuggled in through the admin cookie policy.

The admin API needs same-origin/CSRF, brute-force protection, HttpOnly/Secure cookies and a strict reverse-proxy trust configuration; only logged-in users can see session metadata. The random username/password is not a login credential for inviting target sessions.

By default the platform has no access/session/content logs and no telemetry. The Docker example disables the logging driver for this service, and the external proxy disables the related access/error content logs. Health checks and live redacted status diagnostics in the admin UI are available; this means history cannot be restored after a restart, and historical troubleshooting/auditing features cannot be promised at the same time. The host operating system and external network devices are outside the "this application keeps no logs" guarantee.

Persistence is limited to TOML (settings, account digest, infrastructure keys) and the TLS certificates/ACME state chosen by the deployer; if TLS terminates at an existing proxy, the application trusts only the configured proxy. Running sessions, network addresses, counters, admin login tokens and invitation usage live only in bounded memory. The binary release directory in the configuration example holds read-only release assets, not session data.

Public script download is separate from session registration: since P09, registration needs no invitation by default, and "registration requires an invitation" is a switch in the admin UI. An invitation only reserves platform resources and contains no remote login private key; registration still has rate and concurrency limits. Invitations and temporary routing identifiers must not enter access logs. Disconnection, invitation consumption and resource limits must first be completed as a security PoC.

## Suggested configuration and delivery order

See `deploy/config.example.toml`; it is the complete platform configuration reference (schema 1). Copy it to your own protected configuration and replace the infrastructure identities when deploying; see [platform configuration](deployment/configuration.md). Verify first:

1. Inner SSH routed through the fixed gateway: pinned host identity, wrong logins rejected, the platform itself unable to log in, arbitrary-target forwarding rejected.
2. Non-interactive execution on the three platforms: exact output, exit codes, cancellation and process-tree cleanup; Windows ConPTY verified separately.
3. One-line launch, default refusal, temporary file lifecycle, one-time helper known_hosts.
4. SFTP and the local event stream/TUI.
5. Docker, admin account/configuration reload, live listing and no-log acceptance.

A nice-looking TUI alone does not establish the remote security boundary, and cross-compilation cannot replace native acceptance on the three platforms. The first version does not migrate the existing relay. Pushing the new project to private GitHub is allowed; a public image/official release needs evidence of the behavior above and a separate release decision.

## 2026-09-27 user revisions

- The platform admin UI/API never generates, copies or shows connection commands. Complete connection information is generated only locally on the target and sent privately by the user. Internal routing data is not the same as fields shown in the admin UI.
- Verified programs can be cached and reused by version/platform/architecture/digest; session keys and history never enter the program cache. The current user's cache directory is recommended rather than Program Files.
- Under a threat model that does not consider third-party SSH/terminal vulnerabilities, control capabilities from the target to the controller are disabled by default; returning data is separate from control permissions.
- Current assistance session traffic and latency update every 2 seconds; dark terminal, light web admin UI. The metric definitions and the final Go technology choice are in `client-experience.md`.


## Execution contract after the 2026-10-04 adversarial review

- P01 first delivers an unbypassable ConsentGrant gate; P02 registration and P03 execution both reject construction without authorization. P05 completes the language/one-line entry/cache UX and must not let earlier phases open control first.
- Invitations are valid only within the current relay process epoch and are consumed atomically; the complete register tuple can idempotently re-fetch the ack. Not receiving the first ticket before a restart means registration did not complete; a new invitation is needed, but the same target process does not need to consent again. An established session recovers with a ticket bound to the route public key and the gateway public key plus a new challenge; copying the ticket alone is not enough.
- WSS GET Upgrade, the strict message schema/state machine, stream credit and half-close/RESET races are in the P02 contract. The controller WSS helper must also go through the same gateway SSH authentication. The platform displayID is generated independently and cannot be routed.
- P03 real exec/PTY produce typed events; P04 is explicitly responsible for connecting them to the single bounded activity store and verifying the production loop, and P06 consumes it. Observation truncation does not change real stdout or SFTP, and a slow subscriber cannot block the real stream.
- P02 only verifies the admin DTO allowlist, P07 verifies the actual HTTP/DOM/copy actions, and P08 runs regression, removing circular dependencies between phases.
- P08 first builds and signs the candidate, then runs native acceptance against the same script/manifest/binary/archive digests. A source change or repackaging must not carry over old artifact evidence.
- MIT is the user's explicit choice; VitePress is a development documentation tool, and Node does not enter the client/platform. The current macOS and the windows-legacy Windows machine are the explicitly required test machines; other targets that are unverified are honestly pending. An SSH-only harness is not the same as manual desktop console testing.
