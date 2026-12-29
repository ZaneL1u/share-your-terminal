# Deployment and configuration

The fastest way is the one-command Docker deployment below. You can also deploy the binaries or image from [GitHub Releases](https://github.com/ZaneL1u/share-your-terminal/releases) yourself, or build from source.

## One-command Docker deployment (recommended)

You need a Linux server with Docker and the Compose plugin, a domain whose DNS points at it, and open ports 80, 443 and the helpers' SSH port (default 2222). Then run:

```sh
curl -fsSL https://raw.githubusercontent.com/ZaneL1u/share-your-terminal/main/deploy/docker/install.sh | sh -s -- --domain relay.example.com
```

The script creates `share-your-terminal/` in the current directory, downloads that release's `compose.yaml`, `Caddyfile` and signed client release, checks every file against `SHA256SUMS`, the pinned publisher key and each manifest signature, and starts three containers:

- `init`: on first start runs `share-your-terminal-server admin init`, which writes the configuration and generates the gateway host key, the routing-ticket signing key and the host CA key; later starts keep the existing configuration (`--if-absent`).
- `server`: the platform, with a read-only root filesystem, no capabilities and no container log; the SSH gateway is published on `SHARE_YOUR_TERMINAL_SSH_PORT`.
- `caddy`: the single trusted reverse proxy. It obtains a Let's Encrypt certificate automatically and drops forwarding headers sent by clients.

Then follow the three steps the script prints:

```sh
cd share-your-terminal
docker compose exec server share-your-terminal-server admin claim --bootstrap /tmp/syt/admin.sock --tty   # admin password, shown once
```

1. Sign in at `https://<domain>` with that password and add your helpers' SSH public keys on the helper keys page.
2. Each helper runs `curl -fsSL https://<domain>/ssh/known_hosts >> ~/.ssh/known_hosts` once.
3. The person being helped runs `curl -fsSL https://<domain>/mac | sh` or `irm https://<domain>/win | iex`.

To upgrade, run the script again in the same directory, optionally with `--version X.Y.Z` (the latest release otherwise). Configuration, keys and the admin account live in a Docker volume and are kept. Without the script, copy the files in [`deploy/docker`](https://github.com/ZaneL1u/share-your-terminal/tree/main/deploy/docker), write `.env` from `.env.example`, put the release assets in `releases/` and run `docker compose up -d`.

Port 22 is usually taken by the server's own sshd, so the default is 2222 and helpers run `ssh -J <domain>:2222 <session-id>`. To use 22, move the system sshd to another port or to an internal address first.

The rest of this page covers manual deployment and configuration in detail.

## A dedicated small server is recommended

The platform is the root of trust for "who can connect into a user's computer" (user decision item 7, 2026-11-05). Put `share-your-terminal-server` on its own small server that is not shared with other services, expose only the two ports for HTTPS and the SSH gateway, and limit who can log in to that server.

**What a compromised platform means, stated plainly**: an attacker can register their own helper public key and connect to sessions started afterwards, and can also connect to sessions that are already running (a new public key is accepted once it is pushed to an online target); they can also issue host certificates for forged session IDs and impersonate a target. The platform still never gets helper private keys and cannot decrypt the inner SSH of a normal session; a platform operator without a registered key cannot connect into a user's computer. The one-line launch scripts (`/win`, `/mac`) are also served by the platform, so a compromised platform can serve altered scripts. Security relies on making the platform itself sound; the target does not run a separate allowlist check of its own. See [Security boundaries](../security/model.md).

## Preparation

First read [Platform configuration](../deployment/configuration.md), the [configuration contract (Chinese)](../../engineering/configuration.md) and the [Docker conventions (Chinese)](../../engineering/docker-release.md). `deploy/config.example.toml` is the complete configuration reference and must be replaced with your own protected configuration and infrastructure identities. Configuration uses schema 1 and rejects unknown fields; precedence is CLI > environment variables > TOML > defaults, and overrides take effect only in memory.

Infrastructure identities (gateway host key, routing ticket signing key, host certificate signing key, TLS), the admin password digest and target session keys are kept separate from each other. `share-your-terminal-server admin init` generates the gateway host key, the routing-ticket signing key and the host certificate signing key when it creates a new configuration (three distinct keys, never printed); flags such as `--public-url`, `--ssh-advertise-host`, `--ssh-advertise-port`, `--tls-mode`, `--trusted-proxy` and `--release-directory` write deployment values directly, and `--if-absent` changes nothing when the configuration already exists; for configurations created before P09, `serve` adds this key automatically at startup through the normal atomic configuration write, without printing or logging it. Admin initialization/claiming uses the protected entry points described in the local `share-your-terminal-server admin init` and `admin claim` help; the password is never put in a URL, argv or an ordinary environment variable.

## Network

- **HTTPS**: target registration (WSS), the admin UI, `GET /ssh/known_hosts`, `GET /win`, `GET /mac` and `/releases/*`.
- **SSH gateway** (`server.ssh_listen`, advertised as `ssh_advertise_host:ssh_advertise_port`): helpers must be able to reach it directly. Networks that only allow HTTPS are no longer supported; P09 removed helper access over HTTPS/WSS. When the advertised port is 22, the command shown on the target omits the port.
- `public_url` must be a hostname; the one-line launch scripts do not accept IPv6 literal addresses.

## First-time setup

1. Start `serve`, claim the admin password and log in to the light admin UI.
2. On the “协助方密钥” (Helper keys) page, enter the current password and add team members' public keys (`ssh-ed25519`, or `ssh-rsa` of at least 3072 bits; the same public key cannot be registered twice). Disabling or deleting a key immediately drops that key's existing gateway and inner connections. The page keeps the 50 most recent change records (time, action and fingerprint only), and the home page shows the time of the most recent change.
3. Give helpers the two lines from `share-your-terminal-server helper known-hosts` (or `https://<domain>/ssh/known_hosts`).
4. Put the release directory at `launch.release_directory`: `publisher.pem`, `<os>-<arch>.manifest` and `<os>-<arch>.manifest.sig` for each target, and the assets listed in the manifests. `serve` verifies all signatures and digests at startup; if any item fails, `/win` and `/mac` are not served (they return 503).
5. Optional: enable admin TOTP; turn on "require invitation for registration" (`registration.require_invitation`, off by default) or "show the helper list to users" (`target.show_helpers`, off by default) as needed. Both switches and every key change require re-entering the current password. See [Admin UI](../deployment/admin.md).

`launch.registration = "invite"` in older configurations is now ignored: it is dropped on read and omitted on write-back. Whether an invitation is required depends only on `registration.require_invitation`.

## Docker

The one-command deployment above uses the official image published at `ghcr.io/zanel1u/share-your-terminal:<version>` (the same build as `share-your-terminal-server-linux-<arch>.oci.tar` in the GitHub Release). `deploy/compose.yaml` below is the other route: build locally from the repository Dockerfile and record the immutable image ID; it requires an explicit `SHARE_YOUR_TERMINAL_IMAGE` and does not automatically pull an unverified latest.

```sh
docker build -t share-your-terminal-local:development .
SHARE_YOUR_TERMINAL_IMAGE=share-your-terminal-local:development docker compose -f deploy/compose.yaml config
```

Before running, prepare the state volume, configuration permissions and TLS according to the deployment contract. Compose uses uid/gid 65532, a read-only root filesystem, a disabled container logging driver, dropped capabilities and a restricted tmpfs; do not build production secrets into the image. The example Compose binds 8080 and 2222 only to 127.0.0.1 for local verification; to serve externally, the deployer decides how to expose the HTTPS and SSH gateway ports. Direct TLS and trusted reverse proxy are different modes; the latter trusts only explicitly listed adjacent proxies and cannot accept forwarding headers arbitrarily. See [Local Docker deployment](../deployment/docker.md).

## Upgrades and signing

An upgrade first verifies the new signed manifest, archive and binary digests, and keeps the cache lock of the running version. A rollback likewise verifies the old assets and their provenance, and cannot reuse acceptance evidence from a candidate that has since changed. OS code signing and notarization are optional; without them, SmartScreen, Gatekeeper or antivirus software may warn. The production publisher key and public domain must be configured by the deployer.
