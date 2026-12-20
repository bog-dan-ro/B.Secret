# Vault format v1

The file `$XDG_DATA_HOME/bsecret/vault` (directory 0700, file 0600), one per user, written only by
the core that holds the `flock` on `vault.lock`. Code: `src/vault/`. All integers are
**little-endian**, so a vault moves between sparc64 and amd64 unchanged. Every length is checked
before use.

```
Header            64 bytes
RecipientTable    n_recipients × Recipient
Index             nonce[24] ‖ XChaCha20-Poly1305(K_index, IndexPlaintext, AAD = the 64 header bytes)
Payloads          records, addressed from the index
FileMAC           32 bytes = BLAKE2b-256 keyed with K_file over every byte before it
```

The file size must equal 64 + recipient table + index + payloads + 32 exactly.

Reading order: header → recipient table (not authenticated) → unwrap M with a custody → verify
the FileMAC → decrypt and parse the index. Records are decrypted one at a time on request.

## Header

| Off | Size | Field | Reader rule |
|---|---|---|---|
| 0 | 8 | magic `"BSECRET\0"` | |
| 8 | 2 | version = 1 | else unsupported |
| 10 | 2 | suite = 1 (HKDF-SHA256, XChaCha20-Poly1305, BLAKE2b-256) | else unsupported |
| 12 | 4 | flags: bit 0 = single sign-on on ([sso.md](sso.md)) | any other bit set: unsupported |
| 16 | 16 | vault id (random, fixed for the vault's life) | |
| 32 | 8 | epoch (+1 on every write) | no external check in v1 (see below) |
| 40 | 2 | n_recipients | 1…16 |
| 42 | 2 | reserved = 0 | |
| 44 | 4 | recipient table bytes | ≤ 64 KiB |
| 48 | 8 | index bytes | 44 … 16 MiB |
| 56 | 8 | payload bytes | ≤ 1 GiB |

## Recipients

Each: `type u16 | flags u16 | body_len u32 | body`. Flags bit 0 = critical: a reader that does not
know the type must refuse the vault; it skips an unknown non-critical recipient and writes it back
unchanged. Bits 1–15 are reserved and must be 0.

Every body ends with `nonce[24] ‖ wrapped_M[48]` = XChaCha20-Poly1305(KEK, M, AAD = vault_id ‖
type (u16) ‖ body-before-nonce).

| Type | Recipient | Body before the wrap | KEK |
|---|---|---|---|
| 1 | *retired* (PIV slot, P-256) | was: slot u8, alg u8 = 0x11, card public point [65], ephemeral public point [65], label | **readers refuse it** (`Unsupported`), critical flag or not — see below |
| 2 | PIV slot, P-384 (the card recipient) | slot u8 (retired key-management slot 0x82…0x95 only; PivApplet implements 0x82…0x8C), alg u8 = 0x14, card public point [97], ephemeral public point [97], label (u8 length ≤ 64, UTF-8) | HKDF(IKM = ECDH x (48 bytes), salt = ephemeral point, info = `"B.Secret v1 piv"` ‖ vault_id ‖ slot) |
| 3 | TPM 2.0 sealed KEK | public (u16 length ‖ `TPM2B_PUBLIC`), private (u16 length ‖ `TPM2B_PRIVATE`), pcrs u8 = 0. Both structures as tpm2-tss marshals them (TPM byte order inside), non-empty, each unmarshalling to exactly its length | 32 random bytes sealed by the TPM (below) |
| 4 | Passphrase | salt [16], ops u32 (1…16), memory KiB u32 (8 KiB … 4 GiB) | HKDF(IKM = Argon2id(passphrase, salt, ops, memory), **empty salt**, info = `"B.Secret v1 passphrase"` ‖ vault_id) |
| 5 | Recovery key | salt [16] | HKDF(IKM = the 128-bit recovery key, salt, info = `"B.Secret v1 recovery"` ‖ vault_id) |

The TPM recipient (code: `src/custody/tpm/`) seals its KEK in a keyed-hash object (attributes
fixedTPM, fixedParent, userWithAuth; dictionary-attack protected) whose authValue is the PIN, 1–32
bytes of text (the TPM drops trailing zero bytes of an authValue). Its parent is a primary created on
every use from a fixed storage template — ECC NIST P-384, AES-256-CFB, restricted decrypt, noDA, empty
unique — in the owner hierarchy and flushed afterwards: the same TPM gives the same key until its owner
hierarchy is cleared, which orphans every type 3 recipient. Create and Unseal run in an HMAC session
salted with that primary, with the PIN and KEK encrypted on the way in and the KEK on the way out.
The TPM's lockout plays the card's retry counter. `pcrs` is reserved for a PCR policy; v1 readers
refuse any value but 0.

**Type 1 is retired (2026-12-07).** After NSA's December 2026 guidance — key establishment on P-384 or
P-521 only, P-256 reported broken — a P-256 wrap in the file is an offline exposure whether or not the
core ever uses it, so readers refuse a vault that holds one: re-enrol with a P-384 card slot. No v1
vault in use had one. The TPM custody's primary and session moved from P-256 / AES-128 to P-384 /
AES-256 at the same time (no type 3 recipient existed either).

Points are uncompressed (`04 ‖ x ‖ y`). The bounds on the Argon2id parameters stop a planted file
from making the core spin or exhaust memory. The recovery key is shown once as 26 RFC 4648
base32 characters in groups of four (`ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ`); input is
case-insensitive and ignores `-` and spaces; the two padding bits must be zero.

Removing a recipient must rotate M; without rotation an old copy of the file plus the removed
secret still opens the current master.

### Removing a recipient (decision 5)

The core does it in one write (native `CustodySet`, [protocols.md](protocols.md)); a change of a PIN,
passphrase or recovery key is a removal and a new recipient. A new random M′ replaces M, and:

- every entry's wrapped DK is unwrapped with K_owner(o) under M and wrapped again with K_owner(o)
  under M′, with a fresh nonce; DK, the records and their record versions stay as they are, and so
  do the vault id and the secret ids (16 ms per 1000 entries on the blade, measured in handoff 10);
- each kept card recipient is wrapped again to the public point it holds, with a new ephemeral key
  (no card, no PIN);
- every other kept recipient is made again for M′, since its KEK cannot be had without the secret:
  a TPM recipient gets a new sealed object under a PIN typed again, a passphrase recipient a new
  salt under a passphrase typed again (each may be a new one), and a recovery recipient a new salt
  under the old key retyped — checked by unwrapping the old recipient to M — or under a new key;
- the index, the FileMAC and the header are written under M′ as on every write (epoch + 1).

The old file still opens with the removed secret, to the old M, and shows the entries as they were
then; nothing from it opens the new file. Recipients only added, or put in another order, keep M:
the new ones wrap the current M.

## Key schedule

All HKDF-SHA256 from M with salt = vault_id:

```
K_index    = HKDF(M, info = "B.Secret v1 index")
K_file     = HKDF(M, info = "B.Secret v1 file-mac")
K_owner(o) = HKDF(M, info = "B.Secret v1 owner" ‖ owner(o))
owner(o)   = u8 length ‖ o          (o is 1…255 bytes; the same encoding in every AAD)
DK         = 32 random bytes per secret
```

## Index plaintext

`count u32`, then `count` entries:

| Field | Encoding |
|---|---|
| secret id | 16 bytes, random |
| owner | u8 length (1…255) ‖ bytes, from the identity layer (e.g. `exe:/usr/bin/ksshaskpass`) |
| collection | u8 length ‖ UTF-8 |
| label | u16 length ‖ UTF-8 |
| attributes | u16 count, each: name (u8 length ‖ UTF-8), value (u16 length ‖ UTF-8) |
| content type | u8 length ‖ UTF-8 |
| created, modified | u64 seconds since the epoch |
| record version | u64: the vault epoch at which the value was last written |
| policy | u32, defined by the core: bit 0 = "always for this program" (single sign-on, [sso.md](sso.md)) |
| wrapped DK | nonce[24] ‖ XChaCha20-Poly1305(K_owner(o), DK, AAD = vault_id ‖ owner(o) ‖ secret id) [48] |
| payload offset | u64, into the payload area |
| payload length | u32: 24 + 16 + a multiple of 64, at least 104, at most 24 + 16 + (1 MiB + 64) |

The entries must use the index exactly; nothing may follow the last one.

## Payload records

`nonce[24] ‖ XChaCha20-Poly1305(DK, pad64(value), AAD = vault_id ‖ owner(o) ‖ secret id ‖ record
version u64)`; `pad64` is ISO/IEC 7816-4 padding to a multiple of 64 bytes (libsodium `sodium_pad`,
always 1…64 bytes added). Values are at most 1 MiB. In practice the core decrypts a value into its
1 MiB secure arena, which also holds its keys, so the usable maximum is somewhat lower.

Unwrapping DK and decrypting the record both use the owner the request comes from, not the owner
stored in the entry: a core bug that serves owner A from owner B's entry fails there.

## Integrity and rollback

Records carry their own record version, not the vault epoch (approved deviation R8 from the design,
which put the epoch in every record): the FileMAC over the header (which holds the epoch) and every
other byte ties the whole file to one epoch, so records mixed from two versions of the file fail
the FileMAC. Restoring a whole older file is not detected in v1 (decision 4): there is no external
epoch store yet.

## Writes

Serialize to `vault.tmp-XXXXXX` in the same directory (`mkostemp`: `O_EXCL`, 0600) → `fsync` →
`rename` over `vault` → `fsync` the directory. A crash leaves the old or the new file.

## What an offline reader learns

The vault id, the epoch, the recipient set (types, slots, card public keys, labels, Argon2id
parameters), the number of secrets and their padded sizes. Owners, names, attributes and values
are encrypted.
