#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Publish the archives tested by each native runner without rebuilding.
set -euo pipefail
image="${1:?target repository}:sha-${GITHUB_SHA:?missing commit}"
for arch in amd64 arm64; do
  bundle=bundles/erratalens-server
  if [[ "$arch" == arm64 ]]; then
    bundle+=-arm64
  fi
  source_image=$(sed -n 's/^Image=//p' "$bundle/erratalens.container")
  docker load -i "$bundle"/*.tar
  test "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$source_image")" = "linux/$arch"
  docker tag "$source_image" "$image-$arch"
  # Both bundles use the same Quadlet image name. Free it for the next load.
  docker image rm "$source_image"
  docker push "$image-$arch"
done
docker buildx imagetools create --tag "$image" "$image-amd64" "$image-arm64"
index=$(docker buildx imagetools inspect --raw "$image")
for arch in amd64 arm64; do
  digest=$(docker buildx imagetools inspect "$image-$arch" --format '{{.Manifest.Digest}}')
  jq -e --arg arch "$arch" --arg digest "$digest" '
    (.manifests | length == 2) and
    any(.manifests[]; .platform.os == "linux" and .platform.architecture == $arch and .digest == $digest)
  ' <<< "$index"
done
