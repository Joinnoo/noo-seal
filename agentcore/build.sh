#!/bin/sh
# noo-seal with private circles: the core (core/noo-agent) as a static library, linked by cgo (build tag nooagent).
#   tools/noo-seal/agentcore/build.sh [out]
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
(cd "$here/../../core" && cargo build -p noo-agent --release --lib)
cd "$here"
CGO_ENABLED=1 go build -tags nooagent -o "${1:-$here/dist/noo-seal-private}" ./cmd/noo-seal
