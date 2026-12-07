# Command-Line Reference

This page lists every command of `syt` (target) and `syt-server` (platform). The full arguments of each command are defined by the output of `<program> help <command>` or `<command> --help`. Helpers do not need any program from this project; they only use the standard `ssh`, `scp` and `sftp` that come with the system. See [Helper SSH access](ssh.md).

## Building

End users obtain a verified `syt` through the one-line launcher and do not need to install Go. To build from source:

```sh
go build -o bin/syt ./cmd/syt
go build -o bin/syt-server ./cmd/syt-server
```

On Windows the outputs are `bin/syt.exe` and `bin/syt-server.exe`. Official candidates write the version number through linker flags, and `syt version` prints something like `syt 0.1.0-private.7`; development builds made with a plain `go build` print `syt dev`.

## syt

| Command | Purpose |
|---|---|
| `syt host` | Target: after local confirmation, registers with the platform, shows a one-line `ssh -J` command and waits for a registered helper to connect |
| `syt cache clean` | Cleans unused verified versions and orphaned temporary directories in the per-user cache directory |
| `syt version` | Prints the version |

`syt connect`, connection bundles (`--bundle-output`) and OpenSSH export (`--openssh-output`) were removed in P09. `syt connect` is now an unknown command: stderr is `syt: INVALID_ARGUMENTS: invalid arguments; use --help` and the exit code is 2.

### syt host

```text
syt host --relay HTTPS_ORIGIN [--invitation-file FILE] [--tls-ca-file FILE]
         [--yes[=true|false]] [--show-tui[=true|false]]
         [--lang LANGUAGE] [--download-mode MODE] [--cache-dir PATH]
```

1. After starting, it shows the local confirmation screen with YES selected initially; pressing Enter agrees. Switching to NO with the Left/Right arrow keys and pressing Enter, Esc, q, Ctrl-C, EOF, or having no terminal are all treated as refusal; see [Local consent](consent.md). `--yes` is explicit consent written into the launch command and does not hide the process.
2. After successful registration it shows a line `ssh -J HOST[:PORT] SESSION-ID`. Send this line to the helper; it contains no secret, and only helper keys registered and enabled on the platform can use it to connect. When the gateway port is 22, `:PORT` is omitted.
3. Pressing Ctrl-C or ending the process stops sharing, and the authorization is revoked immediately.

- By default the dark TUI is shown, with this line in the top bar next to a copy hint; the program does not write to the clipboard. With `--show-tui=false`, stdout outputs only this line (once, ending with a newline), and the `SHARING`/`CONNECTED` status lines go to stderr.
- An invitation is needed only when the platform has "require invitation for registration" enabled: it is read from a protected `--invitation-file` or the trusted local terminal, and is never passed as a command-line argument. By default no invitation is needed.
- `--tls-ca-file` adds one trusted CA for the platform HTTPS origin.
- After a network interruption the transport is restored automatically, keeping this launch's local consent, keys and session ID; operations with unknown results are not replayed.

### syt cache clean

```text
syt cache clean [--cache-dir PATH]
```

Cleans tool-owned, unused versions and orphaned stage/run directories under the selected cache root. Running versions are protected by locks; unknown, unsafe or inaccessible content is kept and reported. See [Program cache](cache.md).

## syt-server

| Command | Purpose |
|---|---|
| `syt-server serve` | Runs the TLS registration and relay service, the SSH gateway, the one-line launch scripts and the admin UI |
| `syt-server health` | Health probe; exits within 5 seconds |
| `syt-server admin init` | Initializes the configuration (also generates the host certificate signing key) |
| `syt-server admin claim` | Claims the first admin password through a local channel authenticated by the operating system |
| `syt-server admin reset` | Resets the admin password locally and also turns off TOTP (stop serve before an offline reset) |
| `syt-server admin invite` | Issues a one-time target registration invitation (useful only when "require invitation for registration" is enabled) |
| `syt-server helper known-hosts` | Prints the two lines helpers add once to `~/.ssh/known_hosts` |
| `syt-server launch` | Generates a target local launch file that pins the script digest (an optional method stricter than `/win` and `/mac`) |
| `syt-server version` | Prints the version |

```text
syt-server serve --config FILE --issuer ENDPOINT [配置选项]
syt-server health --config FILE [--tls-ca-file FILE]
syt-server admin init --config FILE
syt-server admin claim --bootstrap ENDPOINT (--output FILE | --tty)
syt-server admin reset --config FILE (--password-file FILE | --stdin)
syt-server admin invite --issuer ENDPOINT (--output FILE | --tty) [--config FILE]
syt-server helper known-hosts [--config FILE]
```

(`[配置选项]` means "[configuration options]".)

`helper known-hosts` prints only platform public keys: `@cert-authority syt-* <host certificate signing public key>` and one line with the gateway host public key; it contains no session ID, target key or private key. The same content is published at `GET /ssh/known_hosts`.

For deployment and configuration options, see [Deployment](../guide/deployment.md) and [Platform configuration](../deployment/configuration.md). The admin UI and management API do not provide connection commands, session IDs or host identities.

## Argument rules

- Value arguments support both `--name value` and `--name=value`, written after the subcommand.
- Unknown commands, unknown arguments, duplicate arguments, missing values and empty values are all rejected; secrets are not passed as command-line arguments.
- Argument limits: at most 64 items, 4096 bytes each, 16384 bytes in total.

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | Internal error or operation failed |
| 2 | Argument or configuration error |
| 3 | Local authorization not granted (`CONSENT_REQUIRED`) |

Diagnostics go only to stderr, in the format `syt: CODE: message`, and contain no secrets, command output or file contents. The exit code of a remote command is reported by the helper's `ssh` and is unrelated to the exit code of `syt host`.
