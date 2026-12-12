#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-1.0.0}"
DOCKERHUB_USER="${DOCKERHUB_USER:-sdars666}"
DOCKERHUB_REPO="${DOCKERHUB_REPO:-ydcloud-platform}"
IMAGE="${DOCKERHUB_USER}/${DOCKERHUB_REPO}"
PUSH="${PUSH:-0}"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "VERSION must look like 1.2.3" >&2
  exit 2
fi

scripts/verify.sh

echo "building ${IMAGE}:${VERSION}"
docker build --build-arg "VERSION=${VERSION}" -t "${IMAGE}:${VERSION}" -t "${IMAGE}:latest" .

echo "verifying image has no embedded credentials"
docker run --rm --entrypoint sh "${IMAGE}:${VERSION}" -c \
  'test ! -f /app/protocol/secrets_seed/cem_env.json && cd /app/protocol && python -m unittest discover -s tests -p "test_*.py"'
if docker image inspect "${IMAGE}:${VERSION}" --format '{{json .Config.Env}}' | grep -q 'ADMIN_PASSWORD'; then
  echo "refusing to continue: image config contains ADMIN_PASSWORD" >&2
  exit 1
fi

if [[ "$PUSH" == "1" ]]; then
  docker push "${IMAGE}:${VERSION}"
  docker push "${IMAGE}:latest"
  echo "published ${IMAGE}:${VERSION} and ${IMAGE}:latest"
else
  echo "built locally; set PUSH=1 to publish"
fi
