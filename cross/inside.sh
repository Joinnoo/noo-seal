#!/bin/sh
# Runs in the container (Containerfile): the core as a static library for the target, then noo-seal linked with it.
#   inside.sh <target> <version>      (NOO_SEAL_REAL_USE=yes: talks to api.joinnoo.com too)
set -eu
target=$1 version=$2 real=${NOO_SEAL_REAL_USE:-no}
case "$target" in
  linux-amd64) rt=x86_64-unknown-linux-gnu cc=x86_64-linux-gnu-gcc goos=linux goarch=amd64 exe=noo-seal-linux-amd64 ;;
  linux-arm64) rt=aarch64-unknown-linux-gnu cc=aarch64-linux-gnu-gcc goos=linux goarch=arm64 exe=noo-seal-linux-arm64 ;;
  windows-amd64) rt=x86_64-pc-windows-gnu cc=x86_64-w64-mingw32-gcc goos=windows goarch=amd64 exe=noo-seal-windows-amd64.exe ;;
esac
triple=$(echo "$rt" | tr - _)
export "CC_$triple=$cc" "AR_$triple=${cc%gcc}ar"
# SQLite without loadable extensions: the core never loads one, and a static binary then calls no dlopen.
export LIBSQLITE3_FLAGS="-DSQLITE_OMIT_LOAD_EXTENSION"
cd /src/core
echo "== core: noo-agent for $rt"
# The libraries Rust's std needs at the link, as rustc names them (Windows: ws2_32, bcrypt, ntdll…).
cargo rustc -p noo-agent --lib --crate-type staticlib --release --locked --target "$rt" -- --print native-static-libs 2>&1 |
  tee /tmp/cargo.log | grep -v '^ *Compiling' || true
lib=${CARGO_TARGET_DIR:-/src/core/target}/$rt/release
[ -f "$lib/libnoo_agent.a" ] || { echo "!! no $lib/libnoo_agent.a" >&2; exit 1; }
# A static link has no libgcc_s: its unwinder is libgcc_eh.
# rustc prints them only when it builds noo-agent, so they are kept beside the archive for a build that finds it fresh.
native=$(sed -n 's/.*native-static-libs: //p' /tmp/cargo.log | tail -n 1)
if [ -n "$native" ]; then echo "$native" > "$lib/native-static-libs"; else native=$(cat "$lib/native-static-libs"); fi
native=$(echo "$native" | sed 's/-lgcc_s/-lgcc_eh/g')
echo "== noo-seal $version for $goos/$goarch (links: $native)"
mkdir -p /out
cd /src/tools/noo-seal
# The repo is read-only here: Go writes nothing in it (-o goes to /out, caches to volumes).
# std's libraries go at the end of the link line (extldflags), after the core's archive, as a static link needs.
ldflags="-s -w -buildid= -X noo/seal/api.Version=$version -linkmode external -extldflags '-static $native'"
[ "$real" = yes ] && ldflags="$ldflags -X noo/seal/api.RealUse=yes"
CGO_ENABLED=1 CC=$cc GOOS=$goos GOARCH=$goarch CGO_LDFLAGS="-L$lib" \
  go build -trimpath -buildvcs=false -tags nooagent,netgo,osusergo -ldflags "$ldflags" -o "/out/$exe" ./cmd/noo-seal
# The no-core build's refusal isn't in it: the core is linked.
! grep -q 'built without the core' "/out/$exe" || { echo "!! $exe has no core" >&2; exit 1; }
ls -l "/out/$exe"
