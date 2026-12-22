<p align="center"><a href="https://joinnoo.com"><img src="assets/header.png" alt="noo-seal, the encryption of Noo's circles" width="100%"></a></p>

[![test](https://github.com/Joinnoo/noo-seal/actions/workflows/test.yml/badge.svg)](https://github.com/Joinnoo/noo-seal/actions/workflows/test.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

# noo-seal: the encryption of Noo's circles

<p align="center"><img src="assets/agent.gif" alt="In Noo on an iPhone, someone asks their agent « Quels fichiers ont changé aujourd'hui ? »; on the computer, Claude Code with noo-seal wakes, runs git, and the answer appears in the chat." width="100%"></p>

> **In Noo:** every photo, message and file in a circle is sealed on the phone before it leaves it. This is that seal,
> written a third time in Go so anyone can check it against the apps' test vectors. It is also the command that lets your
> AI agent be a contact in Noo, holding its own keys on your computer.
>
> [joinnoo.com](https://joinnoo.com) · [App Store](https://apps.apple.com/app/id6828561761) · [Android](https://joinnoo.com/en/beta-android) · [Security](https://joinnoo.com/en/security) · [All of Noo on GitHub](https://github.com/Joinnoo)

[Noo](https://joinnoo.com) is a private social network for iPhone and Android: photos and messages in **circles**,
end-to-end encrypted. This repository is the part of Noo that does the encryption, published so anyone can check it:

- `nc/`: the circle protocol in Go. Device keys, the signed membership log, circle keys and their rotation, sealing and
  opening posts, messages, media, invites, the new-phone QR and sealed sender (below). It is a third implementation, beside the iPhone's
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

## Sealed sender: writing to a circle without saying who you are

Since protocol 12, a phone can post, reply and send a message to a circle **without the server learning who wrote
it**. The server still checks that the writer is a member, and the writer can still delete what they wrote. It works
in three parts, in `nc/` (`sealed.go`, `epochseal.go` and the v2 seals beside each kind), with vectors in
`vectors/sealed-sender.json`:

- **A send pass instead of a login.** Every member of a circle can derive the same 32-byte *send pass* from the
  circle's current key: `HKDF-SHA256(epoch key, info = "noo.send-pass.v1|" + circle + "|" + epoch)`. The server keeps
  only a hash of it. A sealed write comes on a fresh connection with no session, no account and no device id, only the
  header `Noo-Send-Pass: <circle>.<epoch>.<pass>`. The server learns "a member of this circle wrote this", not which
  one. When someone is removed, that epoch's pass is barred, and the next key rotation brings a new one, so a removed
  member's old pass stops working.
- **Seal version 2: the author moves inside.** In version 1, the seal's authenticated data named the author, so the
  server had to know it. A version 2 seal (`magic | 0x02 | epoch | salt | nonce | ciphertext | tag`) uses an empty
  author there. The real author is inside the encrypted part, signed with their device key, so only members see who
  wrote, and nobody (the server included) can change it. Chat messages, thread replies, post bodies and post key
  slips have a v2 form (`ChatSealV2`, `ThreadEntrySealV2`, `PostBodySealV2`, `PostKeySlipSealV2`). A reader refuses a
  v2 seal whose signer isn't in the circle.
- **Delete codes instead of ownership.** Each phone keeps a random *delete secret* `D`. A sealed write carries
  `SHA-256("noo.delete-check.v1" | code)`, where `code = HMAC-SHA256(D, "noo.delete-code.v1|" + id)`. To delete it,
  the phone shows `code`, again with no session. Only the phone that wrote it (or the owner's next phone, which gets
  `D`) can make the code, and the server can't link two writes by the same person.
- **Receipts without names.** « Vu » in a chat is a sealed receipt too (`nc/receipt.go`, kind `NORC`, version 2
  only, vectors in `vectors/sealed-receipts.json`). Each one is a new row with a fresh id and no account, sent with the
  send pass; inside, the reader is named and signed. Members see who read; the server sees only that someone in the
  circle did. A story's « vu » (`NOSV`) is sealed to the story's author's phones only, so other members don't learn who
  watched either. Phones send receipts 20–90 seconds later, at random, so the timing says less.
- **Deleting without a name.** A sealed write is deleted by showing its delete code, without logging in. The
  other phones still need to know: the author's signed delete notice is what lets them erase their kept copies. That
  notice names its signer, so it is sealed under the circle's key (`nc/deletenotice.go`, kind `NODN`, vectors in
  `vectors/sealed-delete-notices.json`). The server relays it to every phone in the circle without being able to read
  it, so it still can't tell who deleted. A phone opens it with the circles it holds and checks the signature against
  the circle's log, as for any delete notice.

What the server still sees: which circle was written to, when, and from which IP address. It doesn't see who wrote.
Connections are kept apart on the phone, so a sealed write never shares a connection with a logged-in request.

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
