#!/bin/sh
# noo-seal with private circles for one Linux or Windows target, built in Docker (Containerfile): nothing on the host.
#   tools/noo-seal/cross/build.sh <linux-amd64|linux-arm64|windows-amd64> [version] [out]
# NOO_SEAL_REAL_USE=yes as for ../build.sh. The file lands in out (default tools/noo-seal/dist/cross/<target>/). The repo
# goes in read-only; Cargo's and Go's caches live in Docker volumes (noo-seal-cross-user-*: the builder isn't root, so not
# the older root-owned ones), so a second build is quick.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
target=${1:?target: linux-amd64, linux-arm64 or windows-amd64}
version=${2:-$(sed -n 's/^var Version = "\(.*\)"/\1/p' "$here/../api/api.go")}
out=${3:-$here/../dist/cross/$target}
root=$(cd "$here/../../.." && pwd)
image=noo-seal-cross:$(shasum -a 256 "$here/Containerfile" | cut -c1-12)
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" - < "$here/Containerfile"
mkdir -p "$out"
docker run --rm -v "$root:/src:ro" -v "$out:/out" \
  -v noo-seal-cross-user-cargo:/usr/local/cargo/registry -v "noo-seal-cross-user-target-$target:/target" -v noo-seal-cross-user-go:/home/builder/go \
  -e CARGO_TARGET_DIR=/target -e GOCACHE=/home/builder/go/cache -e NOO_SEAL_REAL_USE="${NOO_SEAL_REAL_USE:-no}" \
  "$image" sh /src/tools/noo-seal/cross/inside.sh "$target" "$version"
ls -l "$out"
