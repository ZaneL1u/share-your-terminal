#!/bin/sh
# Publish a frozen, verified release candidate to GitHub Releases and, with
# --image, to the GitHub Container Registry.
#
#   scripts/release/publish.sh CANDIDATE_DIR [--image] [--latest]
#
# CANDIDATE_DIR is the directory `go run ./scripts/release candidate freeze`
# produced and `candidate verify --production` accepted. The tag is v<version>
# on the candidate's build commit, which must already be on origin. Release
# notes are the matching CHANGELOG.md section. Only public artifacts are
# uploaded: client archives with their signed manifests, the publisher public
# key, server binaries, OCI image archives, SBOM, provenance, licenses and a
# SHA256SUMS file. Build records stay local (they hold local build paths) and
# deployment-specific bootstrap scripts are not published.
#
# --image pushes both architectures and a multi-arch index to
# ghcr.io/zanel1u/share-your-terminal:<version> (and :latest with --latest).
# It needs `gh auth refresh -h github.com -s write:packages` once.
set -eu

repo=ZaneL1u/share-your-terminal
image=ghcr.io/zanel1u/share-your-terminal
dir=${1:?usage: publish.sh CANDIDATE_DIR [--image] [--latest]}
shift
push_image=false
latest=false
for arg in "$@"; do
	case $arg in
	--image) push_image=true ;;
	--latest) latest=true ;;
	*) echo "unknown option: $arg" >&2; exit 2 ;;
	esac
done

for tool in gh git jq shasum docker; do
	command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done
[ -f "$dir/candidate.json" ] || { echo "not a frozen candidate: $dir" >&2; exit 1; }

version=$(jq -r '.candidate.version' "$dir/candidate.json")
commit=$(jq -r '.candidate.binding.build_commit' "$dir/candidate.json")
tag=v$version
case $version in
*[!0-9A-Za-z.-]* | "") echo "unexpected version: $version" >&2; exit 1 ;;
esac

# The tag must name a commit that is already public.
git fetch -q origin main
git merge-base --is-ancestor "$commit" origin/main || { echo "commit $commit is not on origin/main" >&2; exit 1; }
exists=false
gh release view "$tag" -R "$repo" >/dev/null 2>&1 && exists=true
# A new release is verified with the current tooling. An existing one was
# verified when it was published; later tooling may reject an older candidate,
# so the local files are matched against the published SHA256SUMS instead.
$exists || go run ./scripts/release candidate verify --directory "$dir" --production --commit "$commit" >/dev/null

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT HUP INT TERM
for target in darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64 windows-arm64; do
	cp "$dir/share-your-terminal-$target.zip" "$dir/$target.manifest" "$dir/$target.manifest.sig" "$stage/"
done
for arch in amd64 arm64; do
	cp "$dir/share-your-terminal-server-linux-$arch" "$dir/share-your-terminal-server-linux-$arch.oci.tar" "$stage/"
done
cp "$dir/sbom.json" "$dir/provenance.json" "$dir/licenses.json" "$stage/"
jq -r '.public_key_pem' "$dir/candidate.json" >"$stage/publisher.pem"
(cd "$stage" && shasum -a 256 -- * >SHA256SUMS)

# Release notes: the CHANGELOG section of this version.
notes="$stage/notes.md"
awk -v v="$version" '
	$0 ~ "^## \\[?" v "\\]?( |$)" { on = 1; next }
	on && /^## / { exit }
	on { print }
' CHANGELOG.md >"$notes"
[ -s "$notes" ] || { echo "CHANGELOG.md has no section for $version" >&2; exit 1; }
cat >>"$notes" <<EOF

## Verify

Every client archive has a manifest signed by the publisher key in \`publisher.pem\`; the one-line launchers verify both before running anything. To check the download itself:

\`\`\`sh
shasum -a 256 -c SHA256SUMS
\`\`\`

Server image: \`$image:$version\` (linux/amd64, linux/arm64), or load \`share-your-terminal-server-linux-<arch>.oci.tar\` with \`docker load\`. Self-hosting with Docker: [deploy/docker](https://github.com/$repo/tree/$tag/deploy/docker) when the tag has it, otherwise the [deployment guide](https://zanel1u.github.io/share-your-terminal/en/guide/deployment).
EOF

if $exists; then
	gh release download "$tag" -R "$repo" -p SHA256SUMS -O "$stage/published.SHA256SUMS" --clobber
	cmp -s "$stage/SHA256SUMS" "$stage/published.SHA256SUMS" || { echo "local candidate differs from the published $tag" >&2; exit 1; }
	echo "release $tag already published with identical files" >&2
else
	# Push an annotated tag over git: creating a tag through the API needs the
	# token's workflow scope whenever the commit touches .github/workflows.
	if ! git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null; then
		git tag -a "$tag" "$commit" -m "share-your-terminal $version"
		git push -q origin "refs/tags/$tag"
	fi
	[ "$(git rev-parse "$tag^{commit}")" = "$commit" ] || { echo "tag $tag does not name $commit" >&2; exit 1; }
	flags=""
	$latest || flags="--latest=false"
	# shellcheck disable=SC2086
	gh release create "$tag" -R "$repo" --verify-tag --title "$tag" --notes-file "$notes" $flags \
		"$stage"/share-your-terminal-* "$stage"/*.manifest "$stage"/*.manifest.sig "$stage"/publisher.pem "$stage"/sbom.json "$stage"/provenance.json "$stage"/licenses.json "$stage"/SHA256SUMS
fi

if $push_image; then
	gh auth token | docker login ghcr.io -u "$(gh api user --jq .login)" --password-stdin >/dev/null
	refs=""
	for arch in amd64 arm64; do
		id=$(docker load -q -i "$dir/share-your-terminal-server-linux-$arch.oci.tar" | sed -n 's/^Loaded image ID: //p')
		[ -n "$id" ] || { echo "docker load returned no image ID for $arch" >&2; exit 1; }
		docker tag "$id" "$image:$version-$arch"
		docker push -q "$image:$version-$arch" >/dev/null
		refs="$refs $image:$version-$arch"
	done
	tags="-t $image:$version"
	$latest && tags="$tags -t $image:latest"
	# shellcheck disable=SC2086
	docker buildx imagetools create $tags $refs
	docker buildx imagetools inspect "$image:$version" | sed -n '1,12p'
fi
echo "published $tag"
