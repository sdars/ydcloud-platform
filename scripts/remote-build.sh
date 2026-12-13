#!/usr/bin/env bash
# Build in an isolated remote workspace. Loading a candidate never restarts the service.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
host="${YD_BUILD_HOST:?Set YD_BUILD_HOST to the dedicated SSH builder}"
[[ "$host" != -* && "$host" != *[[:space:]]* ]] || exit 2
mode="${1:---load}"
[[ "$mode" == --load || "$mode" == --verify-only || "$mode" == --stage ]] || exit 2
version="$(awk -F '"' '/^version = / {print $2; exit}' backend/Cargo.toml)"
revision="$(git rev-parse HEAD)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$revision" =~ ^[a-f0-9]{40}$ ]] || exit 2
if [[ "$mode" == --stage && -n "$(git status --porcelain)" ]]; then
    echo 'Publish a committed source tree so the image label matches the Git revision.' >&2
    exit 2
fi
work="$(mktemp -d)"
remote=""
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -o ServerAliveInterval=20 -S "$work/control")
# Arguments contain only fixed commands and locally validated workspace names.
# shellcheck disable=SC2029
on_builder() { ssh "${ssh_opts[@]}" "$host" "$@"; }
cleanup() {
    local result=$?
    trap - EXIT
    if [[ "$remote" =~ ^/tmp/ydcloud-build\.[[:alnum:]]{8}$ ]]; then
        if ! on_builder "rm -r -- '$remote'"; then
            echo "Could not remove builder workspace $remote" >&2
            result=1
        fi
    fi
    ssh "${ssh_opts[@]}" -O exit "$host" >/dev/null 2>&1 || true
    rm -r -- "$work"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
ssh "${ssh_opts[@]}" -o ControlPersist=600 -MNf "$host"
remote="$(on_builder 'umask 077; mktemp -d /tmp/ydcloud-build.XXXXXXXX')"
[[ "$remote" =~ ^/tmp/ydcloud-build\.[[:alnum:]]{8}$ ]] || exit 2
name="yd-build-${remote##*.}"
name="${name,,}"
image="ydcloud-platform:$name"
# Never send runtime state, environment files, credentials or cached dependencies.
{
    git ls-files -z -- Dockerfile .dockerignore docker-compose.yml backend/Cargo.toml backend/Cargo.lock backend/src frontend protocol
    git ls-files -oz --exclude-standard -- 'backend/src/*.rs' 'protocol/tests/test_*.py' 'frontend/tests/*.mjs'
} | tar --exclude='cem_env.json' --exclude='*.env' --exclude='.env*' -cf - --null -T - |
    on_builder "cd '$remote' && mkdir src && tar -xf - -C src"

on_builder "cd '$remote' && bash -se -- '$name' '$image' '$version' '$revision' '$mode'" <<'BUILD'
set -euo pipefail
name="$1"
image="$2"
stage=0
cleanup_build() {
    local result=$?
    trap - EXIT
    if docker container inspect "$name" >/dev/null 2>&1; then
        docker stop --time 30 "$name" >/dev/null || result=1
    fi
    docker buildx rm "$name" >/dev/null || result=1
    if (( stage == 0 || result != 0 )) && docker image inspect "$image" >/dev/null 2>&1; then
        docker image rm "$image" >/dev/null || result=1
    fi
    exit "$result"
}
trap cleanup_build EXIT
trap 'exit 130' INT TERM HUP
cd src
docker compose config --quiet
docker buildx create --driver docker-container --name "$name" --bootstrap >/dev/null
docker buildx build --builder "$name" --progress plain \
    --build-arg "VERSION=$3" --build-arg "REVISION=$4" \
    --output type=docker,dest=../image.tar -t "$image" .
docker load -i ../image.tar
if docker image inspect "$image" --format '{{json .Config.Env}}' | grep -q 'ADMIN_PASSWORD'; then
    echo 'Refusing to release an image with an embedded administrator password' >&2
    exit 1
fi
docker run -d --rm --network none --name "$name" --tmpfs /data \
    -e ADMIN_PASSWORD="$(openssl rand -hex 20)" "$image" >/dev/null
for attempt in {1..15}; do
    if docker exec "$name" ydcloud-platform --healthcheck 2>/dev/null; then break; fi
    sleep 1
done
docker exec "$name" ydcloud-platform --healthcheck
docker exec "$name" sh -ec 'test -s /app/public/index.html && test ! -e /app/protocol/secrets_seed/cem_env.json'
docker stop --time 30 "$name" >/dev/null
cd ..
if [[ "$5" == --stage ]]; then
    stage=1
else
    sha256sum image.tar > image.sha256
fi
BUILD

if [[ "$mode" == --load ]]; then
    on_builder "cd '$remote' && cat image.sha256" > "$work/image.sha256"
    on_builder "cd '$remote' && cat image.tar" > "$work/image.tar"
    (cd "$work" && sha256sum -c image.sha256 && docker load -i image.tar)
    printf 'Verified local image %s\n' "$image"
elif [[ "$mode" == --stage ]]; then
    printf 'Verified remote image %s\n' "$image"
fi
