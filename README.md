# noo-seal: the encryption of Noo's circles

[Noo](https://joinnoo.com) is a private social network for iPhone and Android: photos and messages in **circles**,
end-to-end encrypted. This repository is the part of Noo that does the encryption, published so anyone can check it:

- `nc/`: the circle protocol in Go. Device keys, the signed membership log, circle keys and their rotation, sealing and
  opening posts, messages, media, invites and the new-phone QR. It is a third implementation, beside the iPhone's
  (Swift, CryptoKit) and Android's (Kotlin, Bouncy Castle), which stay in Noo's private repository for now.
- `cmd/noo-seal/`: **noo-seal**, the command that lets an AI agent take part in a circle as a labelled member, holding
  its own keys on its owner's computer. Noo's hosted MCP server (`https://api.joinnoo.com/mcp`) carries only what
  noo-seal sealed; it never sees a key or a word.
- `plugin/`: the Claude Code plugin that installs noo-seal and Noo's MCP server.
- `vectors/`: the protocol's test vectors. The iPhone, Android and this Go code all reproduce them byte for byte, and
  all refuse the cases in `refused.json`.
- `SPEC.md`: the cryptography in one page; the threat model and known limits are at https://joinnoo.com/en/security.

Licence: Apache-2.0 (`LICENSE`). Security problems: `SECURITY.md`.

Noo, and this code, were built with Claude agents (Anthropic's Claude Code), reviewed and directed by Noo's team.
The test vectors, the three implementations agreeing on them, and this public code are how you can check the result.

## Run the test vectors

Go 1.27 or later (`go.mod` pins the toolchain; `go` downloads it if needed):

    go test ./nc/...                 # every vector file, accepted and refused cases
    go test ./...                    # plus noo-seal's own tests

A vector file is JSON: `about`, `spec`, `made_by`, `encoding` and `cases`. Bytes are lowercase hex. Fixed inputs come
from SHA-256("noo-vectors/<label>/0"). ECDSA P-256 signatures are randomised on iPhone, so they are inputs: verify them,
don't expect to recompute them. One case from `vectors/epoch-seal.json`:

    name         family-name-epoch-1        (a circle's name, sealed under epoch 1)
    epoch_key    56bb7bfcb02748a336785b3de1e8e4c57f14e3b08d6dedcb03dd2b93a5c90c21
    salt         752674aa2d99cda71860f5ac53b6c26f7e9560b55d310d84a8800bf39ab93357
    derived_key  73cf844ed996fb2f0772bff8cf54e9fe201fa76fe927b2ec61e00418ba447978
                 = HKDF-SHA256(epoch_key, salt, info for "circle-meta"), 32 bytes
    gcm_nonce    6e17005e72c10c0da854547b
    sealed       header ("NOOC", version, epoch, salt) | AES-256-GCM(derived_key, nonce, plaintext, aad)

To check another implementation, reproduce `derived_key`, `aad` and `sealed` for every case, open every `sealed`, and
refuse every case in `refused.json` with the error it names.

## Build noo-seal reproducibly

See `BUILD.md`. In short: the same Go toolchain (pinned in `go.mod`), `-trimpath`, no build id and no VCS stamp give
the same bytes on any machine for Linux and Windows. Releases are signed with minisign; the public key is
`release/minisign.pub`.
