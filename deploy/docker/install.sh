#!/bin/sh
# Share Your Terminal: install or upgrade a self-hosted platform with Docker.
#
#   curl -fsSL https://raw.githubusercontent.com/ZaneL1u/share-your-terminal/main/deploy/docker/install.sh | sh -s -- --domain relay.example.com
#
# Options:
#   --domain NAME     domain whose DNS points at this server (required on first install)
#   --ssh-port PORT   public port of the helpers' SSH gateway (default 2222)
#   --version X.Y.Z   release to install (default: the latest GitHub release)
#   --dir PATH        installation directory (default ./share-your-terminal)
#   --no-start        download and verify only; do not run docker compose
#
# It downloads compose.yaml and Caddyfile for that release, the signed client
# archives the one-line launchers serve, verifies them (SHA256SUMS, the pinned
# publisher key and every manifest signature), writes .env and starts the
# stack. Re-running it with a newer --version upgrades in place; the platform
# configuration, keys and admin account stay in the Docker volume.
set -eu

repo=ZaneL1u/share-your-terminal
# SHA-256 of the production publisher public key (publisher.pem). Every
# release manifest must be signed by this key.
publisher_sha256=7521d7cc103960883f7c2119752a1f9ac30a3ba21b76c6ec497f76734d34097b
targets="darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64 windows-arm64"

domain=""
ssh_port=""
version=""
dir=./share-your-terminal
start=true
while [ $# -gt 0 ]; do
	case $1 in
	--domain) domain=${2:?--domain needs a value}; shift 2 ;;
	--ssh-port) ssh_port=${2:?--ssh-port needs a value}; shift 2 ;;
	--version) version=${2:?--version needs a value}; shift 2 ;;
	--dir) dir=${2:?--dir needs a value}; shift 2 ;;
	--no-start) start=false; shift ;;
	-h | --help) sed -n '2,18p' "$0" 2>/dev/null || true; exit 0 ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
done

say() { printf '%s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

for tool in curl openssl; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
	fail "sha256sum or shasum is required"
fi
if $start; then
	command -v docker >/dev/null 2>&1 || fail "docker is required (https://docs.docker.com/engine/install/)"
	docker compose version >/dev/null 2>&1 || fail "the docker compose plugin is required"
fi

mkdir -p "$dir"
cd "$dir"
dir=$(pwd)

# Keep earlier answers on upgrade.
if [ -f .env ]; then
	old() { sed -n "s/^$1=//p" .env | tail -n 1; }
	[ -n "$domain" ] || domain=$(old SHARE_YOUR_TERMINAL_DOMAIN)
	[ -n "$domain" ] || domain=$(old SYT_DOMAIN)
	[ -n "$ssh_port" ] || ssh_port=$(old SHARE_YOUR_TERMINAL_SSH_PORT)
	[ -n "$ssh_port" ] || ssh_port=$(old SYT_SSH_PORT)
fi
[ -n "$ssh_port" ] || ssh_port=2222
[ -n "$domain" ] || fail "--domain is required on first install"
case $domain in
*[!A-Za-z0-9.-]* | .* | *. | "") fail "invalid domain: $domain" ;;
esac
case $ssh_port in
*[!0-9]* | "") fail "invalid SSH port: $ssh_port" ;;
esac
[ "$ssh_port" -ge 1 ] && [ "$ssh_port" -le 65535 ] || fail "invalid SSH port: $ssh_port"

if [ -z "$version" ]; then
	version=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" | sed -n 's/^  "tag_name": "v\{0,1\}\([^"]*\)".*/\1/p' | head -n 1)
	[ -n "$version" ] || fail "could not determine the latest release; pass --version"
fi
case $version in
v*) version=${version#v} ;;
esac
case $version in
*[!0-9A-Za-z.-]* | "") fail "invalid version: $version" ;;
esac
tag=v$version
say "Installing Share Your Terminal $version into $dir"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
fetch() { curl -fsSL --proto '=https' --retry 3 -o "$2" "$1" || fail "download failed: $1"; }

raw=https://raw.githubusercontent.com/$repo/$tag/deploy/docker
fetch "$raw/compose.yaml" "$work/compose.yaml"
fetch "$raw/Caddyfile" "$work/Caddyfile"

assets=https://github.com/$repo/releases/download/$tag
mkdir "$work/releases"
fetch "$assets/SHA256SUMS" "$work/SHA256SUMS"
fetch "$assets/publisher.pem" "$work/releases/publisher.pem"
[ "$(sha256 "$work/releases/publisher.pem")" = "$publisher_sha256" ] || fail "publisher.pem does not match the pinned publisher key"
for t in $targets; do
	archive="share-your-terminal-$t.zip"
	if ! awk -v f="$archive" '$2 == f || $2 == "*" f { found=1 } END { exit !found }' "$work/SHA256SUMS"; then
		archive="syt-$t.zip"
	fi
	for f in "$archive" "$t.manifest" "$t.manifest.sig"; do
		fetch "$assets/$f" "$work/releases/$f"
		want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
		[ -n "$want" ] && [ "$(sha256 "$work/releases/$f")" = "$want" ] || fail "checksum mismatch: $f"
	done
	openssl dgst -sha256 -verify "$work/releases/publisher.pem" -signature "$work/releases/$t.manifest.sig" "$work/releases/$t.manifest" >/dev/null 2>&1 ||
		fail "manifest signature rejected: $t"
	grep -qx "version=$version" "$work/releases/$t.manifest" || fail "manifest version mismatch: $t"
	grep -Fqx "asset=$archive" "$work/releases/$t.manifest" || fail "manifest asset mismatch: $t"
done
say "Verified the signed client release for $version."

# Install: replace the release and the deployment files together.
rm -rf releases.new
mv "$work/releases" releases.new
rm -rf releases.old
[ -d releases ] && mv releases releases.old
mv releases.new releases
chmod -R a+rX releases
mv "$work/compose.yaml" compose.yaml
mv "$work/Caddyfile" Caddyfile
umask 077
# Explicitly selected older tags ship a Compose file using the legacy names.
prefix=SHARE_YOUR_TERMINAL
server=share-your-terminal-server
if ! grep -q SHARE_YOUR_TERMINAL_DOMAIN compose.yaml; then
	prefix=SYT
	server=syt-server
fi
cat >.env <<EOF
${prefix}_DOMAIN=$domain
${prefix}_VERSION=$version
${prefix}_SSH_PORT=$ssh_port
EOF
rm -rf releases.old

if ! $start; then
	say "Downloaded. Start it with: cd $dir && docker compose up -d"
	exit 0
fi

docker compose pull -q
docker compose up -d --wait
say ""
say "Share Your Terminal $version is running at https://$domain"
say ""
say "Next steps (in $dir):"
say "  1. Claim the admin password (shown once, only in this terminal):"
say "       docker compose exec server $server admin claim --bootstrap /tmp/syt/admin.sock --tty"
say "  2. Sign in at https://$domain and add your helpers' SSH public keys."
say "  3. Each helper adds the platform host keys once:"
say "       curl -fsSL https://$domain/ssh/known_hosts >> ~/.ssh/known_hosts"
say "  The person being helped runs:  curl -fsSL https://$domain/mac | sh   or   irm https://$domain/win | iex"
