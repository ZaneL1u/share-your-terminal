# Docker quick start

**English** · [简体中文](https://zanel1u.github.io/share-your-terminal/guide/deployment)

Self-host the Share Your Terminal platform with one command. You need a Linux server with Docker and the Compose plugin, a domain whose DNS points at it, and open ports 80, 443 and the helpers' SSH port (default 2222).

```sh
curl -fsSL https://raw.githubusercontent.com/ZaneL1u/share-your-terminal/main/deploy/docker/install.sh | sh -s -- --domain relay.example.com
```

`install.sh` downloads this directory's files for the chosen release, the signed client release the one-line launchers serve, verifies them (checksums, the pinned publisher key, every manifest signature) and runs `docker compose up -d`. Options: `--ssh-port`, `--version`, `--dir`, `--no-start`.

| File | Purpose |
|---|---|
| `compose.yaml` | `init` (creates the configuration and platform keys once), `server` (the platform, read-only and without container logs) and `caddy` (automatic HTTPS, the single trusted proxy) |
| `Caddyfile` | TLS site for `SHARE_YOUR_TERMINAL_DOMAIN`; drops client-sent forwarding headers |
| `.env.example` | `SHARE_YOUR_TERMINAL_DOMAIN`, `SHARE_YOUR_TERMINAL_VERSION`, `SHARE_YOUR_TERMINAL_SSH_PORT`, optional `SHARE_YOUR_TERMINAL_IMAGE` |
| `install.sh` | Download, verify, configure and start; re-run with `--version` to upgrade |

After it starts:

```sh
cd share-your-terminal
docker compose exec server share-your-terminal-server admin claim --bootstrap /tmp/syt/admin.sock --tty
```

Sign in at `https://<domain>` with the password shown, add your helpers' SSH public keys, and have each helper run `curl -fsSL https://<domain>/ssh/known_hosts >> ~/.ssh/known_hosts` once.

Image: `ghcr.io/zanel1u/share-your-terminal:<version>` (linux/amd64, linux/arm64), the same build as the `share-your-terminal-server-linux-<arch>.oci.tar` files in [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases).

Full guide, security model and manual configuration: <https://zanel1u.github.io/share-your-terminal/en/guide/deployment>.
