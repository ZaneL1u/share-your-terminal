# Helper SSH Access

Helpers only use the standard OpenSSH clients that come with the system (`ssh`, `scp`, `sftp`) and do not need to install any program from this project. The one-line command sent by the person being helped contains no secret; whether you can get in depends only on whether your public key is registered on the platform and enabled. The domain, port and session ID below are all synthetic placeholders.

## One-time preparation

1. **Register your public key**. Give your SSH public key (`ssh-ed25519`, or `ssh-rsa` of at least 3072 bits) to the platform deployer, who adds it on the admin UI's “协助方密钥” (Helper keys) page after entering the current admin password. The private key always stays on your own computer; the platform stores only the public key. Once the deployer disables or deletes this public key, your existing connections are dropped immediately and you can no longer connect afterwards.
2. **Add known_hosts**. Fetch the two public key lines from the platform and append them to your own `~/.ssh/known_hosts`; after that, you do not need to confirm fingerprints again when connecting to any session:

   ```sh
   curl -fsSL https://relay.example/ssh/known_hosts >> ~/.ssh/known_hosts
   ```

   The deployer can also run `share-your-terminal-server helper known-hosts` locally on the server to print the same two lines and give them to you through a trusted channel. The first line is `@cert-authority share-your-terminal-*,syt-* <host certificate signing public key>`, which trusts the host certificates the platform issues for each session and matches both current and legacy session names; the second line is the gateway's own host public key, written as the hostname when the port is 22 and as `[hostname]:port` otherwise. When the platform has no signing key yet, this endpoint returns 503.
3. **Network**. Your computer must be able to reach the platform's SSH gateway port directly. Networks that only allow HTTPS are not supported: since P09, access over HTTPS/WSS is no longer provided.

**Upgrading from an older installation?** Refresh the two lines above once before using a full-length session name. If your SSH configuration selects a key with `Host syt-*`, extend that block to `Host share-your-terminal-* syt-*`. Existing short commands still work with their original host keys. Keep host key verification enabled.

## Each connection

After the person being helped agrees, a line like this appears on their screen; paste it and run it as is:

```sh
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

When the gateway port is 22 the command is `ssh -J relay.example share-your-terminal-k7m2p9x4qa`. A session ID is `share-your-terminal-` followed by 10 lowercase base32 characters (excluding i, l, o, u); uppercase is normalized to lowercase. Any user name works; on the outside the platform gateway verifies your public key, and on the inside the target verifies it again against the same enabled list, with the two sides checking independently.

- Without a command, an interactive terminal is opened (PTY; ConPTY on a Windows target).
- With a command, it is non-interactive execution: `ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa 'git status'`. stdout and stderr are returned separately, and the exit code of `ssh` is the remote exit code; when `ssh` itself fails it is 255.
- If you have several keys, add `-i ~/.ssh/helper_ed25519 -o IdentitiesOnly=yes` to offer only the registered one.
- The target rejects agent forwarding, X11, reverse port forwarding and arbitrary TCP forwarding; the gateway only accepts `direct-tcpip` to port 22 of an online session ID, and unknown, offline or malformed IDs all get the same rejection.
- Cancelling a running command drops the whole inner connection (existing behavior since P03); other channels in the same connection end with it, and you need to reconnect.

### Known limitation: do not use `-tt` without a local terminal

Without a local terminal (for example in a script, CI or a pipe), the system `ssh -tt` sends a `pty-req` with size 0×0; the target rejects this request and OpenSSH reports `PTY allocation request failed`. In automation, run the command directly without `-t`/`-tt`; when you need an interactive terminal, run `ssh` in a real terminal.

### Known limitation: do not pipe the output of Windows' built-in `ssh.exe`

When standard output is a pipe, the OpenSSH client that ships with Windows (Win32-OpenSSH, 9.5 at the time of acceptance) does not exit after the remote command ends: it has already received all output and the exit code, but stalls at closing the local output. Running it interactively in PowerShell or CMD, or redirecting the output to a file (`ssh -J … SESSION-ID 命令 > out.txt`, where `命令` is the command), both work normally. When a script needs to process the output, write it to a file first and then read it.

With `-J`, the same client does not report failures at the jump host (the platform gateway) right away: for an unregistered key, a gateway host key mismatch and similar cases, the message is printed first, but `ssh.exe` exits with 255 only when the connection times out. Adding `-o ConnectTimeout=15` is recommended; acceptance only verified that with this value set it exits after about 15 seconds, and the wait without it was not verified. This is client behavior; the platform gateway's rejection itself is immediate.

## Host identity

The target generates a new host key on every launch, and the platform issues an OpenSSH host certificate for it at registration: the principal is the session ID, with no expiry (no session lifetime is introduced). Your `ssh` verifies the certificate using the `@cert-authority` line, so a certificate with the wrong principal, one from another CA, or a plain host public key is rejected.

This also means the platform can issue a certificate for any session ID. The platform is the root of trust for "who can get in"; for the consequences, see [Security boundaries](../security/model.md).

## Stopping and results

When the person being helped presses Ctrl-C or ends `share-your-terminal host`, the authorization is revoked immediately, new connections are refused and existing connections are closed. When the network is interrupted, the target restores the transport automatically and keeps the same session ID, but you need to run `ssh` again for the interrupted SSH connection; commands with unknown results are not replayed automatically, so check side effects first before deciding whether to retry.

## Actual parent shell and local environment

Non-interactive commands are interpreted by the target's shell, so use the syntax of that system; see [Shell differences](shells.md). Unix uses the verified absolute path given by `SHELL` on the target machine, or `/bin/sh` when it is unset. On Windows, the default for exec and for the ConPTY child shell is Windows PowerShell 5.1; when `share-your-terminal host` is started from PowerShell 7, the inherited `PSModulePath` is removed from the child process environment only, so PS5 builds its own module search path, without modifying the parent process or the system environment. The working directory is the target's launch directory and the helper cannot change it; SSH `env` requests are still restricted by an allowlist. For the validation record, see P03 PS7 acceptance.

## Verification status

`tests/internal/helperclient` (a ProxyJump test client implemented with `x/crypto/ssh`) checks the exact stdout, stderr, exit code and cancellation of exec; there is also a set of end-to-end cases that call the system OpenSSH `ssh -J`, `scp` and `sftp`, which are skipped (and reported as skipped) when the system has no OpenSSH client. The P09 access method was accepted once each on macOS and a Windows virtual machine (elevated) on the final candidate `0.1.0-private.8`; see the P09 final candidate acceptance record. Windows ordinary accounts and the manual desktop console have not been accepted yet. Official semantics references: [OpenSSH ssh](https://man.openbsd.org/ssh.1), [ssh-keygen certificates](https://man.openbsd.org/ssh-keygen.1#CERTIFICATES), [sshd known_hosts format](https://man.openbsd.org/sshd.8#SSH_KNOWN_HOSTS_FILE_FORMAT).
