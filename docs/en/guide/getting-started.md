# Getting Started

There is currently no official download or production release. The flow below describes the behavior implemented as of P09; the example domain, port and session ID are all placeholders.

## Three roles

- **Deployer (once)**: deploys `share-your-terminal-server`, and on the light admin UI's “协助方密钥” (Helper keys) page enters the current password to add team members' SSH public keys, which can be disabled or deleted at any time; TOTP two-step verification can optionally be enabled. See [Deployment](deployment.md).
- **Helper (once)**: adds the two `known_hosts` lines provided by the platform to their own `~/.ssh/known_hosts` and confirms they can reach the platform's SSH gateway port directly. See [Helper SSH access](../usage/ssh.md).
- **Person being helped (every time)**: pastes the one-line launcher, chooses Yes on their own machine, and sends the one-line `ssh` command shown on screen to the helper.

## The person being helped

```powershell
irm https://relay.example/win | iex          # Windows PowerShell
```

```sh
curl -fsSL https://relay.example/mac | sh    # macOS / Linux
```

The confirmation screen first shows a security notice with YES selected initially; pressing Enter agrees. Switching to NO with the Left/Right arrow keys and pressing Enter, or pressing Esc, q, Ctrl-C, EOF, or having no terminal at all, refuses. The top bar then shows:

```text
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

Send this line to the helper. It contains no secret; someone without a registered key cannot connect with it. The dark interface shows connections, commands and file transfers in real time; press Ctrl-C to end, and the authorization is revoked immediately. `--yes` is an explicit skip-consent choice written into the launch command; the process remains visible and no startup item or service is created.

## The helper

```sh
ssh -J relay.example:2222 share-your-terminal-k7m2p9x4qa             # interactive terminal, or append a command
scp -J relay.example:2222 ./file share-your-terminal-k7m2p9x4qa:      # transfer a file
sftp -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

## Building from source

```sh
make build
./bin/share-your-terminal host --help
./bin/share-your-terminal-server --help
```

On Windows, name the output files `share-your-terminal.exe` and `share-your-terminal-server.exe`. Users running the final binaries do not need Go, Node or a system sshd. Developer builds use Go 1.26.12.

Continue with [Connections and files](connections.md), [Deployment](deployment.md) and [Security boundaries](../security/model.md). Version history is in the [changelog](../changelog.md).
