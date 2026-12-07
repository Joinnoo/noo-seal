# Building noo-seal, and checking a release

1. Install any Go; `go.mod`'s `toolchain` line makes it fetch the exact toolchain (checked by Go's checksum database).
2. Build one platform the way releases are built:

       CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
         -ldflags "-s -w -buildid= -X noo/seal/api.Version=<version> -X noo/seal/api.RealUse=yes" -o noo-seal ./cmd/noo-seal

   Without `RealUse=yes` the build talks only to a local test server (`noo-seal version` says which servers).

   Linux and Windows builds are byte-for-byte reproducible this way. macOS builds use cgo for the Keychain and are
   code-signed and notarised by Apple, so compare them after removing the signature (`codesign --remove-signature`).
3. Check a downloaded release: `SHA256SUMS` lists every file; `SHA256SUMS.minisig` is signed by the key in
   `release/minisign.pub`:

       minisign -Vm SHA256SUMS -p release/minisign.pub
       shasum -a 256 -c SHA256SUMS

Dependencies are pinned in `go.sum`: `golang.org/x/crypto`, `golang.org/x/sys` and `rsc.io/qr`, nothing else.
