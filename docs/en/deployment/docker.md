# Local Docker deployment

Container distribution is still pure Go. The image builds a static `share-your-terminal-server` with a pinned Go 1.26.12 builder, and the final scratch filesystem copies only the server, the CAs and passwd/group. The CAs come from a pinned distroless image. The multi-architecture digests checked by registry manifest inspection on 2026-10-15 (the Go builder was rechecked on 2026-12-13 together with Go 1.26.12) are in the Dockerfile at the repository root, and the proxy image digest is in `deploy/compose.proxy.yaml`. The digests pin this particular choice; upgrades must be re-verified and must not automatically follow a mutable tag.

OrbStack automatically injects its own CA when a container starts. This image disables that implicit trust-store modification with a local `dev.orbstack.add-ca-certificates=false` label, without changing the host or global daemon settings. See the [OrbStack documentation](https://docs.orbstack.dev/features/https). The test compares the writable-layer differences at creation and at the end, and cannot let extra files through wholesale.

These steps only set up a local container; they do not publish an image or deploy to production. You need a Linux Docker daemon, BuildKit, and a Compose that supports `!override`. Run all commands from the repository root.

```sh
docker build --build-arg VERSION=private-candidate --build-arg REVISION="$(git rev-parse HEAD)" -t share-your-terminal-server:private-candidate .
export SHARE_YOUR_TERMINAL_IMAGE=share-your-terminal-server:private-candidate
docker compose -f deploy/compose.yaml create
```

Only a pinned version or digest is used for later upgrades. The example limits of 1 CPU, 512 MiB memory, 64 PIDs and a 5-second stop grace period are implementation defaults, not values confirmed item by item by the user and not a capacity commitment. Budgets for connections, handshakes and relay buffers are validated separately by the typed configuration. The container runs as 65532:65532 with a read-only root filesystem, all capabilities dropped, and no-new-privileges enabled. The temporary socket directory is a 16 MiB, 0700 tmpfs; there is no host network, privileged mode, Docker socket or host SSH directory.

## Preparing configuration and credentials

A new named volume inherits `/var/lib/syt` from the image as 65532:65532, 0700. The whole directory is writable, so the configuration writer can lock and replace atomically within the same directory. Do not mount only `config.toml`. The image does not generate an infrastructure identity automatically and does not recursively chown external mounts. A bind mount should be prepared by the deployer as 65532:65532, directory 0700, files 0600; under rootless mode / user namespaces, use the actually mapped host UID/GID.

Copy `deploy/config.example.toml` to a private directory of the deployer, edit it, and fill in two independent, canonical base64 Ed25519 platform infrastructure private keys. They are used for the gateway host identity and for routing ticket signing respectively, and must not reuse the admin password digest or a target/controller session key. Configuration and certificate private keys are passed in as files and must never be put in ENV, argv, URLs or the build context. For password initialization use `bootstrap_pending=true` and an empty password hash; at startup an initial password is generated that lives only in memory.

Example values for direct TLS are `public_url="https://relay.example:8080"`, `http_listen="0.0.0.0:8080"`, `ssh_listen="0.0.0.0:2222"`, `tls.mode="direct"`, with the certificate/private_key files set to `/var/lib/syt/cert.pem` and `/var/lib/syt/key.pem`. Also prepare `/var/lib/syt/ca.pem`. The certificate must validate the public hostname. The container health command uses the configured HTTPS origin, so that hostname must resolve inside the container to the reachable local service; a local example can explicitly add `extra_hosts: ["relay.example:127.0.0.1"]` to the Compose server. The port must match the public URL; CA verification cannot be silently skipped.

To copy files into a container that has been created but is not running, use a tar stream on stdin that contains only config.toml, cert.pem, key.pem and ca.pem, with every entry UID/GID 65532 and mode 0600, then `docker cp -a - CONTAINER:/var/lib/syt/`. The tar source directory itself must be private; do not write the archive to logs or source control. Docker administrators can read these files; that is part of the deployment trust boundary.

```sh
docker compose -f deploy/compose.yaml start
# 密码只交给当前明确打开的本地终端，不进入主进程 stdout/Docker logs。
docker compose -f deploy/compose.yaml exec server /usr/local/bin/share-your-terminal-server admin claim --bootstrap /tmp/syt/admin.sock --tty
```

(The comment in the block above says: the password is handed only to the local terminal explicitly opened now, and never enters the main process stdout or Docker logs.)

The claim can succeed only once. A restart before the claim generates a new password and replaces the digest; after the account has been claimed, a restart keeps the digest and configuration. If the claim result is lost because the terminal was closed, stop the service and recover locally with the documented `admin reset --password-file FILE` or `--stdin`; a repeated claim does not deliver again. Cleaning up the protected input file and the TTY is the deployer's responsibility, and the plaintext password must not remain in shell history or screenshots.

## Single trusted proxy

`compose.proxy.yaml` is another transport mode for the same service. First change the configuration to `tls.mode="reverse_proxy"`, `trusted_proxy_cidrs=["172.29.67.3/32"]`, `public_url="https://relay.example:8443"`. The backend still listens on 8080 and is not published to the host; only the single proxy address on this separate bridge is trusted. If the subnet conflicts, the network and the exact CIDR must be changed together.

```sh
docker compose -f deploy/compose.yaml -f deploy/compose.proxy.yaml up -d
```

Put the certificate and private key under `deploy/secrets/` (not committed to Git); Compose secrets mount them as files. The uid/mode of a Compose local file secret may depend on the original file, so make sure in advance that proxy UID 101 can read them and unauthorized users cannot; do not assume the YAML rewrites host permissions. The reverse proxy overwrites Host and the three X-Forwarded headers and removes Forwarded/X-Real-IP. The product also rejects unknown forwarded headers, chained sources, a wrong Origin and untrusted peers; a second proxy layer cannot be added. The proxy disables access/error/content logs and the application logging driver is none; host, external proxy and Docker's own auditing are not eliminated by the application.

## Health, upgrade and stop

`/live` only means the process is alive and `/health` means it is ready; normally both return exactly `ok` plus a newline. Degraded readiness returns 503 with an empty body. Neither endpoint discloses session counts, identity or configuration. The Go `health` command prints nothing to stdout on success, and a non-zero exit means failure. Direct TLS uses the mounted CA; proxy mode probes the backend from the container loopback and cannot carry forwarded headers.

```sh
docker compose -f deploy/compose.yaml exec -T server /usr/local/bin/share-your-terminal-server health --config /var/lib/syt/config.toml --tls-ca-file /var/lib/syt/ca.pem
docker compose -f deploy/compose.yaml stop
# 显式选择新的不可变 SHARE_YOUR_TERMINAL_IMAGE，保留同一个 state volume。
docker compose -f deploy/compose.yaml up -d --no-deps server
```

(The comment in the block above says: explicitly select a new immutable `SHARE_YOUR_TERMINAL_IMAGE` and keep the same state volume.)

In proxy mode omit `--tls-ca-file` and add the proxy override file. Upgrades/restarts keep the account digest and configuration; the online session list lives only in memory and history is not restored. A transport disconnect does not mean an unknown command may be replayed. The stop grace period is for closing listeners and joining streams and process resources; it is not a business session expiry. Do not use `down -v` to upgrade unless you really intend to delete the account/configuration.

## Real container acceptance

```sh
go test -p=1 -count=1 -timeout=15m ./tests/integration -run '^TestP07ContainerLifecycle$'
```

On a real Linux Docker daemon the test builds two local versions and checks named-volume UID/mode, effective isolation, a single claim, pending/claimed restarts, password and atomic configuration transactions, rejection of read-only/single-file mounts, upgrade, Docker health configuration read failure/recovery, stopping during continuous output over real WSS/SSH, single-trusted-proxy admin/WSS, and no log/secret leakage. Docker being unavailable is a failure and cannot be skipped as a pass. Each run uses independent random names and a wave label for its resources, deletes only the containers, volumes and image tags the test itself created, and never prunes resources of other tasks. The current wave's source digest, image ID, actual size and daemon OS/arch are written to a private subdirectory of `SA_VERIFY_OUTPUT_DIR`; passwords and connection material are used only in memory.

The platform's compressed image target is 40 MiB. Acceptance records the actual binary, image inspect and gzip rootfs byte counts, and reports explicitly when the budget is exceeded; a local gzip export is not the same as the registry compressed layer size. Native Linux architecture acceptance on a Docker daemon cannot stand in for native Windows/macOS support, native support on another architecture, or production signing/release verification. The application cannot promise perfect zero residue, complete filesystem auditing, or protection against malicious endpoints or Docker administrators; system caches, swap, host auditing and provider secret files still have to be managed by the deployer.
