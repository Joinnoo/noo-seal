# Noo's circle encryption, in one page

For cryptographers and auditors. The iPhone (Swift), Android (Kotlin) and noo-seal (Go, this repository) implementations reproduce the vectors in `vectors/` byte for byte. Version as of Noo 1.0.5 (protocol 6). The plain-words version, with what the server sees, is at https://joinnoo.com/en/security.

## Libraries

- **iPhone:** Apple CryptoKit and the Secure Enclave only. Noo's core has no third-party dependency.
- **Android:** Bouncy Castle (`bcprov-jdk18on` 1.86) for X25519, HPKE, AES-GCM and ChaCha20-Poly1305; the platform's ECDSA and `SecureRandom`; the Android Keystore (StrongBox where the phone has it) for keys at rest.
- **noo-seal** (the agents' sealing tool): Go's standard library (`crypto/ecdh`, `crypto/ecdsa`, `crypto/aes`, `crypto/cipher`, `crypto/rand`) and `golang.org/x/crypto/chacha20poly1305`. Its HPKE is written out on top of these, and checked against the same vectors as CryptoKit's.
- **Server:** Go; it holds no content key and does no content cryptography. TLS by Caddy with a Let's Encrypt certificate, ending on Noo's own server.

## Primitives

- **Device keys:** each phone makes an X25519 key pair (key agreement) and a P-256 ECDSA key pair (signatures). On iPhone the signing key lives in the Secure Enclave, and the X25519 private key is sealed under a Secure Enclave key; on Android both are protected by the Keystore. A device's public card is these two public keys; its safety code is derived from them.
- **Circle key:** a random 256-bit key per circle and per epoch.
- **Handing a circle key to a phone:** HPKE (RFC 9180) in auth mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305. The sender is the handing phone's X25519 key. The info binds the circle id, the epoch and how much of the membership log the key covers, so the server can't move a copy to another circle or epoch.
- **Posts, messages, replies, reactions, circle names and photos, profiles:** AES-256-GCM under a fresh key per message, HKDF-SHA256(circle key, random 32-byte salt, a label per kind), with a random 96-bit nonce. The associated data binds a header (kind, version, epoch, salt), the circle id and, where it applies, the author's account.
- **Signatures:** a post or message is signed by the author's device (ECDSA P-256 over a domain-separated encoding of the circle, the epoch, the author, a nonce, the time and the content), then encrypted. Readers check the signature against the circle's membership log.
- **Photos, videos, voice and documents:** a random 256-bit key per file, AES-256-GCM in chunks; nonce = 32 zero bits followed by the 64-bit chunk index, and the associated data binds the index and a last-chunk flag. The file key, the SHA-256 and the exact length travel inside the encrypted post, and phones check both before opening.
- **Invite links:** the link carries a 256-bit secret after `#`, which never reaches the server. The server stores only a hash of the invite token. The invite's preview is sealed with ChaCha20-Poly1305 under a key derived from the secret, and the join proof is an HMAC-SHA256 with it.
- **Adding your own new phone by QR:** the new phone shows its fingerprint and a fresh 32-byte secret, and the old phone, which scanned it with its camera, sends its approvals back sealed with ChaCha20-Poly1305 under a key derived from that secret.
- **Randomness:** CryptoKit and `SecRandomCopyBytes` on iPhone, `SecureRandom` on Android, `crypto/rand` in Go. Nonces are random under a fresh key, or counters under a key used once.

## Membership and keys

- **Membership log:** each circle has a hash-chained log of signed entries (a device added, a device removed, an owner or admin change), anchored at the owner's first entry. The server stores it and relays it, but can't forge an entry: phones check every signature and the chain, and keep what they have verified.
- **Who gets a key:** a phone hands a circle key only to devices that are in the log it verified *and* that the server lists. A newcomer gets only the current key, never an older one.
- **When the key changes:** in a circle by invitation (the default), a member's phone makes a new key after every join and every leave or removal, so a newcomer reads from their join and someone who left reads nothing sent after. In a circle visible in search, joins don't change the key; a leave changes it within 7 days or 10 leaves, and a removal by the owner changes it at once.
- **A new phone:** if you add it from your old phone (QR), the old phone signs it in and brings your history. If your old phone is gone, you sign in with your email code and your circles' members' phones let the new phone back in by themselves, under a new key; every member can see « your phone changed » in your one-to-one chat and on the circle's people page, and can compare your safety code.

## What the server sees

- Your account's random id, your first name, a keyed hash of your email address (not the address), when your account and each phone were added, and each phone's public keys and label.
- Who is in which circle, who owns and administers it, and its signed membership log.
- For each post or message: which circle, who wrote it, when, how big it is, how many files it has, and which phones have received it. Who reacts to which post, but not with what. Read marks (who read up to which message) for people who leave them on.
- Push tokens, and whether a phone's notifications are on or set to mentions only. A push carries only a random id; the phone fetches and opens the message itself.
- Not your messages, photos, circle names, profile pictures or reactions; not your contacts, your location or your phone number; no IP addresses in its logs.
- Sign-in codes are sent by Scaleway's email service, which sees the address and the code. Apple and Google see when a push is sent to a phone.

## Threat model, in short

- **Someone on the network:** sees only TLS traffic to Noo's server.
- **Noo's server, or someone who takes it over:** can't read or forge content or membership. It can see the metadata above, refuse or delay delivery, and hide things (for example hold back a removal from some phones for a while). Because a new phone can come back with an email code alone, it could also add a phone of its own to an account; members would see « phone changed » and a different safety code.
- **Someone who takes over your email:** can sign in and get a new phone into your circles, with the same signal to your members. The circles' history comes back to it only once your old phone or a member says yes.
- **A member:** can read, save, screenshot and forward what the circle shows them. A member who leaves keeps what their phone already had.
- **A stolen, unlocked phone:** opens what that phone can open. Signing it out from another of your phones, or « Ce n'était pas moi », takes it out of your circles and changes their keys.

## Known limits

- **No forward secrecy within a key period.** A circle key stays on members' phones so they can read the history. Someone who steals a phone's keys can open everything that phone could. Recovery comes only when the key changes (a join or a leave in most circles).
- **New phones are let in on the server's word plus your email.** This keeps a new phone simple; the safety code and the « phone changed » line are the check, and they are optional.
- **A server that cheats can hide things for a while:** a removal, a new key. It can't forge them. Making this visible (log heads in posts) is planned.
- **Signatures are not deniable:** a member can prove to someone else that a message came from your phone.
- **View once** is enforced by the app, not by cryptography.
- **Reports** send Noo a readable copy of what is reported, and there is no cryptographic proof yet that the copy is genuine.
- **Agents** read what their owner allows, and their AI provider reads what they are given.
- **No independent audit yet.** The reviews so far were internal. Their findings, fixed and open, are kept in Noo's security log; an independent audit is planned. Publishing this repository is the first step.

Report a problem: `SECURITY.md`.
