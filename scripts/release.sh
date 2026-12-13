#!/usr/bin/env bash
# Compile and test on the SSH builder. Only the local Docker CLI handles registry credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${YD_BUILD_HOST:?Set YD_BUILD_HOST to the dedicated SSH builder}"
version="$(awk -F '"' '/^version = / {print $2; exit}' backend/Cargo.toml)"
if [[ "$version" != "${VERSION:-$version}" || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "VERSION must match the package version in backend/Cargo.toml" >&2
    exit 2
fi
if [[ "${PUSH:-0}" != 1 ]]; then
    exec scripts/remote-build.sh --load
fi
python3 -B scripts/check_repo_secrets.py

readonly repository=docker.io/sdars666/aurora-vault
readonly tags=("ydcloud-platform-$version" "ydcloud-platform-latest")
engine=(docker --host "ssh://$YD_BUILD_HOST")
"${engine[@]}" version --format '{{.Server.Version}}' >/dev/null
result="$(scripts/remote-build.sh --stage)"
candidate="${result##* }"
[[ "$candidate" =~ ^ydcloud-platform:yd-build-[a-z0-9]{8}$ ]] || exit 1
cleanup_tags=("$candidate")
cleanup_release() {
    local status=$?
    trap - EXIT
    "${engine[@]}" image rm --no-prune "${cleanup_tags[@]}" >/dev/null || status=1
    exit "$status"
}
trap cleanup_release EXIT
trap 'exit 130' INT TERM HUP
label_version="$("${engine[@]}" image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$candidate")"
label_revision="$("${engine[@]}" image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$candidate")"
[[ "$label_version" == "$version" && "$label_revision" == "$(git rev-parse HEAD)" ]] || exit 1
for tag in "${tags[@]}"; do
    if "${engine[@]}" image inspect "$repository:$tag" >/dev/null 2>&1; then
        echo "Builder already has $repository:$tag. Preserving that image." >&2
        exit 1
    fi
done
for tag in "${tags[@]}"; do
    ref="$repository:$tag"
    "${engine[@]}" tag "$candidate" "$ref"
    cleanup_tags+=("$ref")
    "${engine[@]}" push "$ref"
done
