# Noo protocol test vectors

Made by NooCore (`app/NooCore/Tests/NooCoreTests/ProtocolVectors.swift`) from fixed keys,
salts and nonces. The spec is [`../README.md`](../README.md). Every other implementation
(`android/noo-core`) must reproduce each byte here, and open what NooCore sealed.

- Bytes are lowercase hex, text is UTF-8.
- Fixed inputs come from `vectorBytes(label)`: SHA-256("noo-vectors/<label>/0"), truncated.
- ECDSA P-256 signatures are randomised, so they are inputs: `signatures.json` records the one
  each message got. Verify them; don't expect to recompute them.
- `from-kotlin.json` goes the other way: written by `android/noo-core` (RFC 6979 signatures,
  so it is fully fixed), opened by NooCore (`KotlinVectorsTests`). Regenerate it with
  `cd android && NOO_WRITE_KOTLIN_VECTORS=1 ./gradlew :noo-core:test`.
- `refused.json` holds seals and blobs a hostile server or a broken disk could hand a phone
  (a flipped tag, the wrong circle or author, a relabelled epoch, chunks swapped, dropped or
  added). Every reader must refuse each one, with the error named there.
- `contact-list.json` is your contacts list (U185, `../contact-list.md`), sealed and wrapped by NooCore (`ContactListTests`):
  open it (HPKE is randomised, so it is not remade), refuse each of `refused`, and merge each of `merges`; `android/noo-core`'s
  `ContactListTest.opensTheIphonesList` does.
- `post-once.json` is one post sealed once for several circles, its thread and its tools
  (`../post-once.md`, made by `PostOnceVectors.swift`); `android/noo-core`'s
  `PostOnceVectorsTest` reproduces it.
- `circle-colour.json` is the colour each phone shows for a circle, with its fallbacks, and a
  post's signed `circles[]` carrying it (`../post-once.md#circle-colour`, made by
  `CircleColourVectors.swift`); `android/noo-core`'s `CircleColourVectorsTest` reproduces it.
- `noo-blocks.json` is the language block and the pictures a phone shows of Noo's own text
  (`../../ux/welcome-circle.md`, made by `NooBlocksVectors.swift`); `android/noo-core`'s
  `NooBlocksVectorsTest` reproduces it.
- `direct-log.json` is a direct circle's log, its devices added with method 5 through a shared
  circle, the logs a phone refuses, which devices count for a reader, and a phone brought in with
  method 3 (`../post-once.md#direct-messages`, made by
  `DirectLogVectors.swift`); `android/noo-core`'s `DirectLogVectorsTest` builds it.
- `view-once.json` is a view-once photo on a post sealed once: its body, the key part the
  server deletes with the photo, a screenshot notice, and what a reader refuses
  (`../post-once.md#view-once`, made by `ViewOnceVectors.swift`); `android/noo-core`'s
  `ViewOnceVectorsTest` reproduces it.
- `quotes-and-reactions.json` (0.3.3) holds replies that quote (a reply's `ref`) and how each
  resolves, reactions (entry kind 7) folded with hearts, the pills, and three bodies a reader
  refuses (`../post-once.md#quotes`, made by `QuoteReactionVectors.swift`);
  `android/noo-core`'s `QuoteReactionVectorsTest` reproduces it.
- `discussions.json` (protocol 4, T442) is a circle's chat: messages (`NOOH`) with a channel, a
  thread, quotes, mentions and reactions, the fold a phone shows, the messages a reader refuses,
  channels in the circle's metadata, and a group's log trusted through the entry that added the
  reader (`../discussions.md`, made by `DiscussionVectors.swift`); `android/noo-core`'s
  `DiscussionVectorsTest` reproduces it byte for byte.
- `member-profile.json` (U81) is a member's picture and "about" line sealed for one circle
  (`NOOA`, bound to the account), and an empty profile (`../member-profile.md`, made by
  `MemberProfileVectors.swift`); `android/noo-core`'s `MemberProfileVectorsTest` reseals it
  byte for byte and opens it only as that account.
- `typing.json` (U108) is a typing signal, started or stopped, sealed for one circle (`NOOG`,
  bound to the account, 256 bytes inside) (`../typing.md`, made by `TypingVectors.swift`);
  `android/noo-core`'s `TypingVectorsTest` reseals it byte for byte.
- `circle-portrait.json` (T2) is a circle's photo sealed in its own file (`NOON`, bound to
  `string("portrait")`), a removed photo, and the chat's circle notes (kind 10) a reader shows or keeps
  unseen (`../circle-portrait.md`, made by `CirclePortraitVectors.swift`); `android/noo-core` reseals it
  byte for byte.

- `invite-links.json` (T7) is every form of link a phone opens as an invitation: a circle's invite or
  group link (`v2`), a person's own link (`p1`), the forms refused, and the invite card a chat shows
  (« Join Famille », then the link). Hand-written, not made by a test: apps from build 39 to 1.0.5
  write and open exactly these. NooCore's `InviteLinkFormsTests`, `android/noo-core`'s
  `InviteLinkFormsTest` and both apps' `T7InvitationTests` read it.

Regenerate (only when the protocol changes on purpose, with a new version number):

    cd app/NooCore && NOO_WRITE_VECTORS=1 ./test.sh --filter ProtocolVectors

`./test.sh` fails if a vector changes without that.
- `documents.json` (U148) is a document in a chat: the ChatBody `file` {media, name} (Android's parity body
  byte for byte), a small file sealed with a fixed key and the chat message carrying it (RFC 6979, fully fixed;
  open it with `discussions.json`'s circle), the bodies a reader shows as a document or as text, and noo-seal's
  name cleaning. Made by `tools/noo-seal/nc/document_test.go` (`NOO_WRITE_DOCUMENT_VECTORS=1`).
- `sealed-sender.json` (I22, protocol 12, `../../privacy/sealed-sender.md`) is sealed sender: the send pass, its
  check and the `Noo-Send-Pass` header; delete codes and checks; EpochSeal version 2 (no author in the AAD) for a chat
  message, a thread entry, a post body and a post key slip, each with its AAD, inner and sealed bytes and the author it
  opens to; and the refused cases (v2 served as named, v1 served as sealed, a card that isn't the named author's). RFC
  6979 signatures, fully fixed. Made by `tools/noo-seal/nc/sealed_vectors_test.go` (`NOO_WRITE_VECTORS=1`); the
  server's `TestSealedVectorsMatchTheServer` checks its pass and delete checks against it.
- `sealed-receipts.json` (sealed sender step 2b) is « vu » without names. A chat read mark is EpochSeal version 2
  `NORC` (an `m_` message, and an `r_` reply in an older 1:1), with its AAD, inner and sealed bytes and the reader it
  opens to. A story « vu » is `NOSV`, sealed to the author's phones only (HPKE auth mode from a fresh sender key, padded
  to 4 copies), with its fixed keys and the viewer it opens to. Refused cases: a card that isn't the named reader's, a
  version-1 header, a view opened by a phone that isn't the author's, served for another post, or signed by the wrong
  card. RFC 6979 signatures, fully fixed. Made by `tools/noo-seal/nc/receipt_vectors_test.go` (`NOO_WRITE_VECTORS=1`).
- `sealed-delete-notices.json` (I22 119–122) is the delete notice of a sealed delete. Each post notice of
  `delete-notices.json` is sealed, byte for byte, under the circle's key: EpochSeal version 2 `NODN`, info
  `noo.delete-notice.v1`, no binding. A reader tries each circle it holds, then checks the inner notice as usual
  (`inner_notice_valid`). Refused cases: opened under another circle, an inner naming another circle, a circle notice,
  a version-1 header. Made by `tools/noo-seal/nc/deletenotice_vectors_test.go` (`NOO_WRITE_VECTORS=1`).
- `noma-trailer.json` (I22 128) is the mailbox access keys a sealed log entry carries, so members of a private circle
  can wake each other. The plaintext under the log key is the v2 entry, then `subject key (32) | signer key (32) | u8 1
  | "NOMA"`. `entries`: `membership-log.json`'s entries 0 to 4 with a trailer; `learnt_by_a_phone_of_a_papa`: the keys a
  phone keeps from them (last in log order wins, never its own account's); `split`: no trailer, zeros, one key, an
  unknown version, a cut trailer. Made by `tools/noo-seal/nc/logtrailer_vectors_test.go` (`NOO_WRITE_VECTORS=1`).
- `private-circles.json` (I25, protocol 13, `../../privacy/private-circles.md`) is private circles: a server credential
  key and its public half, a circle's `M`, its public parameter and two sealed ids, a daily credential (the server's
  answer and the phone's stored form), a presentation that verifies to the sealed id and day, send endorsements for
  three members and a wake token for two of them, and a membership log entry v3 sealing a v2 entry, with its hash.
  Fixed seeds and randomness, fully fixed. Made by `crypto/noo-circles/tests/vectors.rs`
  (`NOO_WRITE_VECTORS=1 cargo test`); the proofs are in `crypto/noo-circles/SPEC.md`.
  Android (I31): `android/noo-core`'s `PrivateCirclesTest` replays every case through the UniFFI bindings the phone
  ships (`crypto/noo-circles-uniffi`, `app.noo.core.circles.ffi`): params, sealed ids, the credential, the presentation,
  the endorsements and wake token, and the v3 entry with its hash.
- `link-previews.json` (U129) is hand-written: the link a writer's phone previews, the fields read
  from a page's head, and what a reader keeps of a card (`../link-previews.md`); NooCore's
  `LinkPreviewVectorsTests` and `android/noo-core`'s `LinkPreviewVectorsTest` must give each one.
- `unread.json` (T5) is hand-written: what counts as unread, the app icon's number, the tab dots and
  a circle's ring (`../../ux/notifications.md`); NooCore's `UnreadRuleVectorsTests` and `android/noo-core`'s
  `UnreadRuleVectorsTest` must give each one.
