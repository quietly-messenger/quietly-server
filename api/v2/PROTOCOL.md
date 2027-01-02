# Quietly Protocol v2

**Status:** design approved on 1 January 2027, not implemented yet. New code follows this document, and a change to the protocol is made here first. Until v2 is in place, `api/v1/PROTOCOL.md` describes what the running code does. There has been no outside cryptographic review.

**Compatibility:** none with v1. There are no v1 users to migrate, so v2 clients and servers do not speak v1, and no fallback to v1 exists (§15).

Why each choice was made, what was rejected, and the sources are in [`docs/v2/DESIGN.md`](../../docs/v2/DESIGN.md). Client storage, PIN and background behaviour are in [`docs/v2/CLIENT_SECURITY.md`](../../docs/v2/CLIENT_SECURITY.md). The key words MUST, SHOULD and MAY are used as in RFC 2119.

## Contents

1. [Conventions](#1-conventions)
2. [Suite and primitives](#2-suite-and-primitives)
3. [Identity](#3-identity)
4. [Prekeys](#4-prekeys)
5. [Handshake](#5-handshake)
6. [Ratchet](#6-ratchet)
7. [Sealed sender](#7-sealed-sender)
8. [Padding](#8-padding)
9. [Message content](#9-message-content)
10. [Attachments](#10-attachments)
11. [Delivery tokens and abuse limits](#11-delivery-tokens-and-abuse-limits)
12. [Linking a second device](#12-linking-a-second-device)
13. [Registration](#13-registration)
14. [HTTP, WebSocket and push](#14-http-websocket-and-push)
15. [Agility and downgrade](#15-agility-and-downgrade)
16. [Federation](#16-federation)
17. [Parameters](#17-parameters)
18. [Known leaks and accepted risks](#18-known-leaks-and-accepted-risks)
19. [Reserved](#19-reserved)

---

## 1. Conventions

The v1 conventions (§1 there) stay: JSON over HTTPS with TLS 1.3, base64url without padding, big-endian unsigned integers, Unix milliseconds, unknown JSON fields ignored, a missing required field is an error. Changes:

- The version string is `quietly/2`, the version byte is `0x02`, the base path is `/v2`.
- `||` is concatenation. `u16`, `u32`, `u64` are big-endian. `H(x)` is SHA-256.
- `LH(label, x) = H(label || 0x00 || x)`.
- `KDF(ikm, salt, label, ctx, n) = HKDF-SHA256(ikm, salt, info = label || 0x00 || suite_u16 || ctx, n)`. `Z32` is 32 zero bytes.
- Every binary structure below has a fixed layout. A parser MUST reject a structure whose length is not exactly what the layout says.
- `user_id` is derived from the account key (§3.1) and no longer assigned by the server. Timestamps are unsigned.
- TLS: the server MUST offer `X25519MLKEM768` and clients SHOULD prefer it, because TLS is what hides recipients, tokens and signed requests from someone recording traffic today.

---

## 2. Suite and primitives

One protocol version carries one cryptographic suite. There is no negotiation of individual algorithms.

**Suite `0x0201`:**

| Purpose | Algorithm | Source |
|---|---|---|
| Handshake KEM | ML-KEM-1024 (FIPS 203) + X25519 | Go `crypto/mlkem`, `crypto/ecdh` |
| Ratchet KEM, sealed-sender KEM, device identity KEM | ML-KEM-768 (FIPS 203) + X25519 | same |
| Signatures | ML-DSA-65 (FIPS 204) + Ed25519, composite (§2.1) | Go `crypto/mldsa` (Go 1.27 or later), `crypto/ed25519` |
| AEAD, ratchet and attachments | ChaCha20-Poly1305 | `golang.org/x/crypto` |
| AEAD, sealed sender and linking | XChaCha20-Poly1305 | `golang.org/x/crypto` |
| Hash, KDF, chain KDF | SHA-256, HKDF-SHA256, HMAC-SHA256 | Go standard library |
| Signature pre-hash | SHA-512 | Go standard library |
| Password hashing | Argon2id | `golang.org/x/crypto` |

No primitive is implemented in Quietly. Both halves of a hybrid are always used, and a failure in either half is a failure of the whole.

ML-KEM decapsulation keys are stored as 64-byte seeds and ML-DSA private keys as 32-byte seeds.

### 2.1 Composite signatures

`CompSign(sk, ctx, M)` is `id-MLDSA65-Ed25519-SHA512` from the IETF LAMPS composite signature specification:

```
Label = "COMPSIG-MLDSA65-Ed25519-SHA512"
M'    = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || SHA-512(M)
sig   = ML-DSA-65.Sign(mldsa_sk, M', context = Label) || Ed25519.Sign(ed_sk, M')
pk    = mldsa_pk (1952) || ed25519_pk (32)                       = 1984 bytes
sig   = mldsa_sig (3309) || ed25519_sig (64)                     = 3373 bytes
```

X25519 results of all zeros and ML-KEM keys that fail the FIPS 203 input check MUST be rejected. Both signatures MUST verify. `ctx` is the domain string of the structure being signed and is never empty. This text was checked against draft 19 and its test vector on 1 January 2027. The final RFC's label, prefix and test vectors win over this text if they differ. Composite component keys MUST NOT be used on their own or for anything else.

### 2.2 Hybrid secrets

Where several secrets feed one KDF, the ML-KEM secret comes first and the KDF context always includes a hash of the public keys and ciphertexts involved. The first rule keeps the input in the order NIST SP 800-56C expects (approved secret first). The second is what SP 800-227 §4.6.3 asks for: a plain KDF over two secrets does not preserve IND-CCA security.

### 2.3 Domain strings

| Use | String |
|---|---|
| user id | `quietly/2 user-id` |
| account key fingerprint | `quietly/2 account-key` |
| device record | `quietly/2 device-record` |
| device list signature | `quietly/2 device-list` |
| device identity | `quietly/2 device-identity` |
| prekey manifest signature | `quietly/2 prekey-manifest` |
| one-time prekey hash | `quietly/2 one-time-prekey` |
| session associated data | `quietly/2 session-ad` |
| handshake | `quietly/2 handshake` |
| handshake transcript | `quietly/2 transcript` |
| session tag | `quietly/2 session-tag` |
| ratchet root | `quietly/2 ratchet-root` |
| ratchet message | `quietly/2 ratchet-msg` |
| sealed sender | `quietly/2 sealed-sender` |
| sealed sender ephemeral | `quietly/2 sealed-ephemeral` |
| attachment | `quietly/2 attachment` |
| device link offer, grant, comparison code | `quietly/2 link-offer`, `quietly/2 link-grant`, `quietly/2 link-confirm` |
| safety number | `quietly/2 safety-number` |
| request signature | `quietly/2 request` |
| account key from the recovery code | `quietly/2 account-seed` |
| check characters | `quietly/2 check` |
| identity reset, account deletion | `quietly/2 identity-reset`, `quietly/2 account-delete` |
| proof of work, registration and first contact | `quietly/2 pow`, `quietly/2 intro-pow` |
| server to server | `quietly/2 s2s` |

---

## 3. Identity

v1 had no account key: each device was its own identity, contacts compared one safety number per device, and nothing but the server's word said which devices an account had. v2 adds a key for the account.

| Key | Type | Lives on | Use |
|---|---|---|---|
| Account Identity Key, `AIK` | composite signature | the **primary** device, and the recovery code (§3.5) | signs the device list, an identity reset, account deletion |
| Device Signing Key, `DSK` | composite signature | one device | signs prekeys and HTTP requests |
| Device Identity KEM key, `IDK` | X25519 + ML-KEM-768, 32 + 1184 = 1216 bytes | one device | handshake, sealed sender, confirmation |

### 3.1 User id

The client computes `user_id` from the account key it registers:

```
user_id = first 16 bytes of LH("quietly/2 user-id", u16 aik_alg || AIK_pub), with UUID version 8 and variant bits set
aik_alg = 0x0001 for the composite signature of §2.1
```

The server MUST check it at registration and MUST keep the ids of deleted and reset accounts reserved for good. The id does not change when the account key is reset (§3.6). A contact's client MUST check the account key it is given: for an account never seen before, `user_id` derives from the first key and the chain of reset statements (§3.6) leads from there to the current one; for a pinned contact, the chain starts at the **pinned** key. A chain has at most `max_resets` statements, and no key appears in it twice. Anything else is refused as a false answer by the server. A server can therefore not change the key behind a known `user_id` by itself.

### 3.2 Device record

```
offset  size  field
0       1     version = 0x02
1       2     suite
3       16    user_id
19      2     device_id          u16, 1 for the first device, not reused under one account key
21      8     created_at         u64 ms
29      1984  DSK_pub
2013    1216  IDK_pub            x25519 (32) || mlkem768_ek (1184)
                                                       total 3229 bytes
```

`record_hash = LH("quietly/2 device-record", record)`.

### 3.3 Signed device list

```
size  field
1     version = 0x02
2     aik_alg
16    user_id
4     list_version        u32, grows
8     issued_at           u64 ms
2     next_device_id      u16, never decreases under one account key
1+n   username            length, then lower-case ASCII
1+n   server host name    length, then lower-case ASCII
1     count               1..10 entries, 1..5 different devices
37·n  device_id (2) || primary (1: 0x01 or 0x00) || suite (2) || record_hash (32)
      ascending by (device_id, suite), exactly one device marked primary
```

Signed with `CompSign(AIK, "quietly/2 device-list", list)`. `username` and host name are written as `1+n`: a length byte and the bytes. The username follows v1 §15: 3 to 32 characters of `a-z`, `0-9` and `_`. The host name is the HOST of §14.1: lower case, only `a-z 0-9 . : [ ] -`, international names in their `xn--` form, with the port if it is not 443. `:443` is refused, so that one server has one spelling.

A device exists only if it is in the current list. The server can withhold a list, but it cannot add, replace or hide a device inside one, nor attach a known account to another username.

**Publishing.** `PUT /v2/device-list` is the only way to add or remove a device. It carries the list, its signature and the records of new devices, and the request is signed by the `DSK` of the **currently active primary device**. The only other calls that change the list are restore and reset (§3.5, §3.6), which need `AIK` too. The server applies a list only if `list_version` is higher than the stored one; a repeat of the stored list with identical bytes succeeds. A device signs a next list only after it has verified the signature of the current one under its own pinned `AIK`; otherwise it would sign whatever devices the server had put into its answer. Before it signs, it compares its clock with the server's and asks the user to set it right if they are more than 5 minutes apart. The server refuses a new list whose `issued_at` is more than 5 minutes ahead of its own clock (`timestamp_out_of_window`): a list from a clock that is far ahead would stay the newest until that time has come. The device stores a new list before it sends it and never signs two different lists with one version. Normally the version grows by 1. It may jump by any amount, for the server and for contacts alike: a restore does not know the newest number (§3.5), and a server may have gone back (§14.2). A limit would protect nobody, since a list needs `AIK`, but could lock the owner out. Whoever has a stolen `AIK` can use up the numbers; the cure for a stolen key is a reset, which is not bound by them (§3.6). Removed devices lose their prekeys, queue and live sockets in the same transaction. A removed linked device never had `AIK` and cannot put itself back. The primary re-signs a list that is older than `list_refresh_days`.

**Rules for a contact's client:**

- Pin `AIK_pub`, and under that key the highest `list_version` and the list hash. Reject a lower version, or the same version with different bytes. Accept any higher one.
- Refuse a list whose username or host name differs from the pinned one, that contains a device id which this client has seen removed, or that gives another record hash for a device and suite it knows. In `PUT /v2/device-list` the server also refuses a lower `next_device_id` and a device id below the stored one that the stored list does not have. Neither a contact nor the server checks that for a **restore**: after a server went back, its list can be one that the owner's devices never saw, and an honest repair would be refused for good. All these comparisons, except username and host name, are made between lists under **one** account key. After a valid reset (§3.6) nobody compares anything else with the list under the old key.
- Send only to devices that are in the signed list **and** that the server still serves.
- When a new list is accepted, delete the sessions, skipped keys and waiting envelopes of every device that is no longer in it, remember its id as removed under this account key, and refuse anything it sends later. The user's own devices do the same, which also stops `sync.*` from a removed device.
- A new device under the pinned `AIK` is trusted without a question, and the chat shows one line saying that the contact added a device.
- Every message carries the sender's own list version and hash, and those of the recipient's list that the sender used (§9.1). A higher version than the pinned one, a device that is not in the pinned list, or another `device_ident` (§5.3) means: refetch. If the server keeps returning an older list, tell the user that it is withholding an update. If someone used a list for **our** account that is newer than what the server gives us after a refetch, or has a version we know with another hash, warn: the server is showing others a different list, or someone else has our account key.
- A list older than 60 days is marked on the contact's page.

A device compares its own stored list with the server's at every start. Of two lists of one account, the one under the key with more resets before it is newer, and under the same key the one with the higher version. This holds only if one chain is the beginning of the other. If they part, somebody else has used an earlier key: the client keeps its pinned key and warns.

### 3.4 Fingerprints and the safety number

```
aik_fp       = LH("quietly/2 account-key", u16 aik_alg || user_id || AIK_pub)
device_ident = LH("quietly/2 device-identity", aik_fp || u16 device_id || record_hash)
```

There is one safety number per pair of **accounts**. It does not change when either side links or removes a device.

- **QR code:** `0x02 || lower aik_fp || higher aik_fp`, 65 bytes, as base64url text without padding, because many QR libraries damage raw bytes. The scanning app computes both values itself and compares. This is the recommended check.
- **Contact code:** `quietly-contact:<host>/<username>#<base64url of aik_fp>`, shown as a QR code, adds a person. The app reads it only with its own scanner and never as a link. It fetches the identity and marks the person as verified only if the `aik_fp` is exactly the current one; otherwise it says that the code is old or belongs to somebody else. This verifies one direction: the person who showed the code still has to scan one.
- **Digits:** `h(0) = LH("quietly/2 safety-number", aik_fp)`, `h(i) = H(h(i-1) || aik_fp)`. The first 30 bytes of `h(5200)` are shown as six groups of five digits, lower `aik_fp` first. Each group is five bytes read as a big-endian number, modulo 100000, with leading zeros. That is 60 digits for the pair, as now, with about 100 bits per side.

### 3.5 Who holds the account key

One device is the **primary**, normally the phone. Linked devices do not get `AIK`. A linked computer that is infected or was linked by trickery can read and send messages until it is removed, and after removal it is out.

The account key is derived from a **recovery code**, so that losing the primary does not lose the identity:

```
code       = 20 random bytes, shown as 32 base32 characters plus two check characters
mldsa_seed || ed25519_seed = HKDF-SHA256(code, Z32, info = "quietly/2 account-seed" || 0x00 || u16 aik_alg, 64)
```

`aik_alg` and not the suite goes into this derivation, so a code on paper survives a change of suite. The app shows the code at registration and later in settings after the PIN. Nothing about it is stored on the server.

**Restoring** works on a linked computer and on a fresh installation:

1. **Find the account.** A linked computer knows its `user_id` and asks only for the code. A fresh installation asks for the server address, the **username** and the code, and fetches `GET /v2/users/{username}`. The code alone is not enough: `user_id` comes from the **first** account key (§3.1), so after a reset (§3.6) it cannot be computed from the current code.
2. **Check before sending.** The device derives `AIK` from the code. It follows the reset chain from `user_id` to the current key as in §3.1, compares that key with the derived one, and checks that the list verifies under it and names this username and server. A device that holds reset statements itself (§14.2) uses its own chain if the server's is the beginning of it. If the code gives an earlier key of the chain, the app says that this code has been replaced. If it gives none of them, the app says that code and username do not belong together, or that the server may have been set back to an old state (§14.2). In both cases nothing is sent to the server. In the last case the app also says **not** to try an older code, and to use a device that was linked before, if there is one (§14.2).
3. **Choose the devices.** The app shows the other linked devices, and the user confirms which ones stay. This matters on a fresh installation, which has no older state to compare with: a server that hands out an old list could otherwise bring a removed device back. There, no device is selected in advance. If a removed one is chosen all the same, contacts who saw the removal refuse the list until the primary removes that device again. They cannot say so, but the messages that other own devices get go on naming an older list of ours (`pl`, §9.1). If that lasts for more than a day after a restore, the app names this cause and offers to remove the devices that were chosen. A linked computer whose own list is newer than the server's goes by its own.
4. **Send** `POST /v2/account/restore` with a new list, in which this device is the primary and the old primary is gone. Nobody who restores can know whether the list at hand, the newer one of its own and the server's (§3.3), is the newest of all. Therefore:

   - `list_version` is the current Unix time in **minutes**, or the version at hand + 1 if that is higher. So a later restore has the higher version, whatever the server has forgotten. Ordinary lists go on from there by 1. The one exception is a restore within minutes of several ordinary changes that the server has forgotten; a further restore some minutes later cures it.
   - `next_device_id` grows by a random step from 100 to 199, and a fresh installation takes the new `next_device_id` - 1 as its id.

   If a number would pass 2^31 or 60 000, somebody has driven it up, and the app says that a reset is needed. A fresh installation adds its record and manifest; a linked computer keeps its id and keys.

The call also takes **reset statements that the server lacks** (§14.2), in order and starting at the key it has stored. The server follows them as a contact does, applies `max_resets` and the rule against repeated keys, and checks the list under the key at their end. So a whole chain and the current list are replaced in one step, and the numbers are treated as in a reset. All records of the list go along, and both tokens with their versions (§11), which the server takes without comparing. Without statements the server needs the records only of devices that it does not know and ignores others, and it takes no tokens: they have their own calls. The device's own manifest may be missing when it repairs an account; it then uploads one afterwards. A request holds about 20 statements, which is enough for that many resets since the backup.

The server refuses a restore unless the signing device is the one marked primary in the list that is sent, and a reset unless it is also the only one. Statements, lists and records are public, so a removed device could otherwise send an old list in which it still exists. The stored primary need not be gone from the list that is sent, since a repair sends the current list as it is.

If a repair is refused because a device has another record on the server (an old phone linked another device under the same id after the server went back), the primary sends a new list without that device, again as a restore.

The request is signed by the device's own `DSK`; what authorises it is the `AIK` signature on the list. It takes effect at once. All devices get a notice, contacts see only a grey "changed a device" line, and the safety number stays. The code restores identity and username, not messages.

**Without the code**, a lost primary cannot be replaced. Linked devices go on working as they are, but nothing can be added or removed, and in the end the user needs a new account. There is no reset by a linked device alone, not even a delayed one: it would let an infected computer take the account while the phone is switched off.

### 3.6 Removing a device and resetting the identity

| Situation | Action | Contacts see |
|---|---|---|
| Linked device retired, lost or suspected | the primary removes it and rotates the contact token (§11) | nothing |
| Primary lost, locked with a good PIN | restore with the code (§3.5) | "changed a device" |
| Primary possibly opened by someone else, or the code seen by someone | **reset** | "safety number changed" (§3.8) |

**Whoever holds `AIK` controls the account.** A lost primary still contains a copy behind its PIN, so the app asks which of the last two cases applies and recommends the reset when in doubt.

A **reset** replaces everything, not only the account key:

- a new code and `AIK`; the old code is void, and the reset is not sent before the app has shown the new one;
- a new device: next `device_id`, new `DSK`, `IDK` and prekeys; the new list contains only it, and all other devices have to be linked again, since the user may not know which one is the problem;
- new intro, contact and wake tokens; all sessions deleted.

`POST /v2/account/reset` carries `CompSign(AIK_old, "quietly/2 identity-reset", user_id || u16 aik_alg || AIK_old_pub || AIK_new_pub || H(new list))`, the new list, record and manifest. The server refuses a reset that would make the chain longer than `max_resets` or repeat an earlier key. It applies it only if the stored key is the old one, and from then on refuses anything signed with the old key.

**Numbers in the new list.** `list_version` is the current Unix time in minutes. `next_device_id` goes on with the random step of §3.5, and the device takes the new `next_device_id` - 1, so that no old id comes back. If that would pass 60 000, which happens only when somebody with the old key drove it up, the device takes the lowest id that no list it has seen contains, and `next_device_id` is that id + 1. When the account key changes, the server deletes all devices of the old key with their queues, records and wake tokens and compares no numbers.

The server gives the new intro and contact token the version 100 after the stored one and returns both numbers, since a fresh installation does not know them. It keeps all reset statements and returns them with the identity, so that anyone can follow the chain.

A device that does not hold `AIK` yet, such as a new phone after a theft, first does steps 1 and 2 of §3.5 with the old code.

**Before every reset the app asks whether there is a newer recovery code than the one in use here.** On a server that went back (§14.2), a replaced code works again. A second reset of the same old key would split the chain: every contact who has seen the first one refuses the account for good, and no device can repair it. So if there is a newer code, the app sends no reset and waits for a device that holds the reset statements. The question comes on every device, because one that was restored with the old code from such a server has a state that looks right. To make it answerable, the app shows the date with each code and asks the user to write it down too. A **restore** with an old code does no lasting harm.

A contact's client, when it switches to the new key (§3.8), deletes everything that it keeps per device under the old one (§5.5: per `device_ident`, never per device id alone) and the token. A linked device that sees an unexpected new `AIK` for its own account stops, warns and keeps its data.

If someone has an unlocked primary in their hands they have everything the owner has, and can race the owner with the same rights. No rule fixes that; the answer is a new account.

### 3.7 A server never erases a client

v1 told clients to wipe everything on `device_revoked`. In v2 that would let a faulty or hostile server destroy the only copy of an account. An error from the server stops synchronisation and shows a question. Local data is erased only when the user asks for it on this device, or after the user confirms it once the client has seen a list signed by the pinned `AIK`, with a higher version, that lacks this device, or `CompSign(AIK, "quietly/2 account-delete", user_id || u64 timestamp)`. That statement is required for `DELETE /v2/account`, where its time may be 5 minutes off. The server keeps it with the reserved `user_id` and adds it to the error `device_revoked` that the account's devices get afterwards, together with the reset statements, so that each of them can check it from the key it has pinned.

### 3.8 When a contact's account key changes

This happens only after a reset, and only with a valid chain from the pinned key (§3.1).

- **The safety number was verified with this contact:** incoming messages under the new key are shown with a mark, and sending stops until the user accepts the new key. The contact is then "not verified" until the numbers are compared again.
- **It was never verified:** the client switches to the new key by itself and puts a notice into the chat. The user had nothing to compare with before either, and a warning that everyone learns to dismiss protects nobody.

In both cases queued messages are never sent under the old key again.

---

## 4. Prekeys

A **prekey pair** is X25519 (32) || ML-KEM-1024 encapsulation key (1568) = 1600 bytes. Signed prekeys and one-time prekeys have the same shape.

### 4.1 Manifest

One signature covers everything a device publishes:

```
offset  size  field
0       1     version = 0x02
1       2     suite
3       16    user_id
19      2     device_id
21      4     manifest_id        u32, grows
25      8     created_at         u64 ms
33      4     spk_id             u32, never reused, not 0
37      1600  SPK_pub
1637    1     count              0..32
1638    36·n  otpk_id (u32, never reused, not 0) || LH("quietly/2 one-time-prekey", otpk_pub)
```

Signed with `CompSign(DSK, "quietly/2 prekey-manifest", manifest)`. Every KEM prekey has to be signed: with an unsigned one, a malicious server could hand out its own ML-KEM key and leave only X25519 protecting the conversation from a future quantum attacker. Hashing the one-time keys into one manifest does that with a single 3.3 KB signature instead of one per key.

### 4.2 Rotation replaces the whole pool

Every `spk_rotation_days` a device uploads a new manifest with a new signed prekey and `otpk_batch` new one-time prekeys. The server replaces the old pool in one transaction. There is no top-up call and no low-prekey signal. The server hands out at most one one-time prekey per device per day (§4.3), so 32 last longer than a message can wait in the queue.

An upload is about 57 KB (77 KB as base64) every three days.

### 4.3 Bundle fetch

Unauthenticated, as in v1. The response holds the manifest, its signature and at most one one-time prekey that the manifest covers. The per-target, per-window idempotency of v1 §7.2.1 stays: everyone who fetches in the same `otpk_window_h` window gets the same one-time prekey. When none are left the field is `null` and the handshake uses the signed prekey pair.

An initiator MUST check, before use:

- the device list under the pinned or newly pinned `AIK`, and the record hash;
- the manifest signature under that record's `DSK`;
- that `user_id`, `device_id` and `suite` are equal in the request, list, record and manifest;
- that the one-time prekey's id is in the manifest and its hash matches;
- that `manifest_id` is not lower than one seen before for this `device_ident`;
- that `created_at` is not in the future (5 minutes allowed) and not older than `manifest_max_age_days`.

One key is used per UTC day at most. So a manifest cannot have run out while the number of UTC days it has touched, the day of its upload included, is at most `count`. If the server then returns no one-time prekey, the client logs it and shows it in the connection details; the session is still allowed.

### 4.4 When private prekeys are deleted

A phone can stay locked for days with messages waiting, so deletion waits for the queue, but never without a limit:

- **A used one-time prekey:** `otpk_keep_h` after the end of the window of its first use (windows are UTC days of the envelope's `server_ts`) **and** the queue drained after that moment.
- **Everything else in a replaced manifest:** `spk_grace_days` after replacement **and** the queue drained after that moment.
- **At the latest** `message_ttl_days` + 1 day after the manifest was replaced, whatever the server says. Otherwise a server could keep old keys alive by never letting the queue run empty.

"Drained" means a fetch that returned `remaining = 0`. Envelopes parked under §5.3 do not count. If two rules apply to a key, the earlier one wins. A client that comes back after a long time drains its queue before it rotates.

---

## 5. Handshake

Initiator device `A`, responder device `B`. `A` has verified `B`'s bundle. `KP` is the one-time prekey pair if there is one, otherwise the signed prekey pair.

### 5.1 Initiator

```
EK_A         fresh X25519 key pair
RA           fresh ratchet key pair: X25519 || ML-KEM-768 ek (1216 bytes public)
(SS, CT)   = ML-KEM-1024.Encaps(KP.mlkem)                      CT is 1568 bytes

DH1 = X25519(IDK_A.x, SPK_B.x)
DH2 = X25519(EK_A,    IDK_B.x)
DH3 = X25519(EK_A,    SPK_B.x)
DH4 = X25519(EK_A,    OTPK_B.x)                                omitted without a one-time prekey

AD  = LH("quietly/2 session-ad", device_ident_A || device_ident_B)
TH  = LH("quietly/2 transcript",
         suite || AD || u32 generation || EK_A || u32 spk_id || SPK_B_pub
         || u32 otpk_id || OTPK_B_pub || CT || RA_pub)         otpk_id = 0 and no key bytes without one

RK || CK_A = KDF(SS || DH1 || DH2 || DH3 [|| DH4], Z32, "quietly/2 handshake", TH, 64)
session_tag = first 8 bytes of LH("quietly/2 session-tag", TH)
```

`RK` is the first root key and `CK_A` is `A`'s first sending chain. All shared secrets and `EK_A`'s private half are wiped.

### 5.2 Initial message, type 0x01

```
offset  size  field
0       1     version = 0x02
1       1     type = 0x01
2       2     suite
4       32    device_ident_A
36      32    EK_A_pub
68      4     generation
72      4     spk_id
76      4     otpk_id
80      1568  CT
1648    1216  RA_pub
2864    4     n
2868    var   ciphertext (tag included)
```

Until `A` decrypts a reply, **every** message it sends in this session has type 0x01 with the same first 2864 bytes and a growing `n`. If the first one is late or lost, a later one starts the session.

That works only while `B` still has the private prekeys, so an unanswered session has a short life. A type 0x01 message MUST be accepted by the server within `unanswered_session_h` of the bundle fetch. After that `A` first drains its queue. If no reply came, it stops **sending** in the session but keeps it for decryption, and chooses again by §5.5. That leads back to a confirmed session if there is one, and otherwise to a new bundle and a start with the next `generation`, in which it sends again what §5.7 says. It does this by itself if something is waiting for an answer, without the user writing again.

To a device that has never confirmed a session, `A` starts at most four times, whoever triggers it: at first, and 1, 3 and 9 days after the first start. After that, messages wait, the app says "not accepted yet", and a further start follows only when the user writes or presses "try again", at most once in 7 days.

### 5.3 Responder

1. Open the sealed blob (§7). It names a sender `user_id` and `device_id`, which nobody has proved yet.
2. If a session with this device already has this `EK_A_pub`, check that the first 2864 bytes equal the stored ones and decrypt with that session. Do not run the handshake again.
3. Take `device_ident_A` from the pinned list. If the sender or device is unknown, or the value differs from the one in the message, fetch the sender's identity once. Lookups caused by incoming messages are limited to `incoming_lookups_per_hour` in all, of which non-contacts get at most half and ids that turn out not to exist at most three, and are skipped for blocked accounts. An envelope over the limit, or for which the directory cannot be reached, is parked on the device, acknowledged, and retried, oldest first, for up to 7 days; at most `requests_max` are parked, and the request list shows "unknown sender, waiting".
4. After the fetch:
   - same `AIK`, value now matches: continue;
   - same `AIK`, value still differs: **refuse** the message;
   - `AIK` changed for a known contact: check the chain and follow §3.8, then continue.

   The crypto library takes the expected `device_ident_A` as an argument and enforces the comparison.
5. Refuse an `EK_A_pub` already in the replay cache, an unknown `spk_id` or `otpk_id`, `spk_id` 0, and an `RA_pub` whose halves fail the checks of §2.1. After step 6 has computed `TH`, refuse a `session_tag` that does not belong to it. Prekey ids start at 1.
6. Compute the same secrets, derive `RK` and `CK_A`, decrypt. On failure, drop the message and keep no state. On success, add `H(EK_A_pub)` to the replay cache, which keeps it for as long as the private prekeys of that manifest exist.
7. If this account is not an accepted contact, put the message into requests (§9.6).

Which message types are valid:

| We are | State | Accept | Send |
|---|---|---|---|
| initiator | no reply decrypted yet | 0x03 | 0x01 |
| initiator | after the first reply | 0x03 of that first chain, 0x02 | 0x02 |
| responder | our first chain | 0x01 of this handshake, 0x02 | 0x03 |
| responder | later | 0x01 of this handshake (late arrivals), 0x02 | 0x02 |

Anything else is dropped.

### 5.4 Accept message, type 0x03

`B`'s first sending chain adds an encapsulation to `A`'s **long-term** ML-KEM key:

```
RB                fresh ratchet key pair
(ss_r,  ct_r)   = ML-KEM-768.Encaps(RA.mlkem)
(ss_id, ct_id)  = ML-KEM-768.Encaps(IDK_A.mlkem)
dh              = X25519(RB.x, RA.x)
part            = RB_pub || ct_r || ct_id                      1216 + 1088 + 1088 = 3392 bytes

RK || CK_B = KDF(ss_r || ss_id || dh, RK, "quietly/2 ratchet-root", H(part || RA_pub || IDK_A_pub), 64)
```

```
version (1) || type = 0x03 (1) || suite (2) || part (3392) || u32 pn || u32 n || ciphertext
```

Every message of that first chain has type 0x03. Its `pn` is 0, since the responder has no chain before it; any other value is refused. After it, both sides use type 0x02.

What this buys: only the real device `A` can read the reply, even against an attacker with a quantum computer who forged `A`'s first message by breaking X25519. When `B` decrypts a type 0x02 message from `A`, `A` is authenticated by ML-KEM as well. The library exposes this per session as `peer_confirmed`. For the initiator it becomes true with the first 0x03 that decrypts, since only the holder of the signed ML-KEM prekey can have produced it. It proves that the peer holds `IDK_A`'s ML-KEM key; that the account key behind it belongs to a certain person is what the safety number is for. No signature is made over a conversation, so nobody gets a transferable proof of who talked to whom.

Before confirmation, `A`'s first messages are authenticated by X25519 only. That is the same guarantee Signal gives today, and it needs a quantum computer at the time of the attack, not a recording.

### 5.5 Choosing between sessions

Each session has a `generation`: 1 for the first, and one more than the highest known for that `device_ident` when a client deliberately starts over. "Known" counts only sessions that this device started itself and sessions with `peer_confirmed`; otherwise a forged first message with the highest possible value would prevent every later start. The highest known value is kept when sessions are deleted. 0 and values of 2^31 or more are refused. Only the peer itself can push the number to that end, and then only this conversation cannot be restarted; the app says so.

| A session is | when |
|---|---|
| **proven** | this device has decrypted a message in it |
| **confirmed** | `peer_confirmed` is set (§5.4): a 0x03 decrypted for the initiator, a 0x02 for the responder |
| **set aside** | this device or the peer declared it broken (§5.6), and no message has been decrypted in it since |
| **receive-only** | it comes from a restored old copy of the store (§5.6); this is for good |

The client keeps two more values **for each peer device**, and they survive the deletion of sessions:

- `ever_confirmed`: a confirmed session with this device exists or existed. It never goes back.
- `waiting_since`: when this device first sent something in any session that the peer started and has not confirmed. Any confirmation clears it.

To send, a device goes through these steps and takes the first session that fits:

1. **The best proven session**, if it is not set aside and may be used. An unconfirmed one may be used only if `ever_confirmed` is not set and `waiting_since` is not older than `unanswered_session_h`.
2. **Its own newest start** (highest `generation`) that is not proven and not set aside, if it is not older than `unanswered_session_h` (§5.2).
3. **The best confirmed session**, even if it is set aside, if step 2 failed only because the start is too old. Anyone can make a device believe that a good session is broken, and an unanswered start can also mean that the peer is offline.
4. **A new session** that it starts, within the limits of §5.2.

Receive-only sessions are never used. "Best" means, and the first difference decides: confirmed before not confirmed; not set aside before set aside; higher `generation`; smaller `TH`.

So nobody stays on a session that the other side never received, and a session that works is never left because of a start of one's own: whoever starts over sets the others aside first (§5.6). When two people write to each other at the same moment, each first answers in the session it could read; both sessions become confirmed, and then both sides choose the same one. A first message alone never moves a conversation that has had a confirmed session, whatever its `generation` and `TH`: only someone with the sender's ML-KEM key can confirm. And without any confirmed session, somebody who forges first messages can catch the answers for one day at most, even with a new forged message every day, because `waiting_since` belongs to the device and not to a session.

**Confirming quickly.** Two answers are sent in the session they answer, even if another one is chosen for sending:

- A responder that decrypts a type 0x01 message in a session that is not confirmed sends an empty `ack` (§9.2) of type 0x03 there if it has another proven session with that device or holds content from this one (below). This is true for any `generation` and again for later 0x01 messages, since an earlier `ack` may have been lost.
- An initiator that decrypts a 0x03 and has nothing to send in that session sends an `ack` of type 0x02. That confirms the session for the responder. An `ack` of either kind can get lost, so as long as the session is not confirmed and the reason holds, the responder repeats its own 1 hour, then 6 hours, then 24 hours after the one before, and then stops.

An `ack` goes only to accepted contacts and to the user's own devices, and never into a receive-only session. Each side sends at most one per session and hour and `acks_per_day` per peer device; several messages that arrive together get one. What a limit stops is put off and not dropped, and the session with the newest message goes first. Both wait for the random delay of a delivery receipt (§9.3), so that an `ack` shows no more about when a phone is active than a receipt does. Nothing else answers an `ack`, so there is no loop.

**Holding.** If `ever_confirmed` is set, content from a session that is not confirmed is held until the session is confirmed. `sync.*`, `hello`, `ident`, `rcpt` and the mark `rs` (§5.6) **always** wait for confirmation, since their effect lasts: a forged `sync.contact` could replace the keys of all contacts on a new device, and a forged `rcpt` would keep messages that a forger caught from being sent again. There is one exception: the token of a held `hello` may be used for sending in that same session.

After 24 hours without confirmation, held `text` and `media` are shown with the mark "sender not confirmed", without delivery receipt, download or clickable links; if confirmation comes later, the mark goes and the receipt is sent. Everything else is never processed without confirmation. At most `held_max` messages are held for each session, oldest dropped first, and none longer than `message_ttl_days`. When a session is deleted, only held `text` and `media` stay, until they have been shown, and at most `held_max` per peer device for all deleted sessions together. Nothing of it had a receipt, so the real sender sends it again (§5.7).

**Therefore a device sends at most `held_max` messages, receipts included, in a session of its own before it is confirmed.** The rest waits, shown as "sending", and goes out after the confirmation. Otherwise a long monologue to somebody who is offline would overflow there without a trace.

Without these rules someone who breaks X25519 in the future could take over an old conversation by starting a new session.

**Keeping.** Sessions that are not chosen stay for decryption and go after `message_ttl_days`. Per peer device there are at most `max_sessions_per_device` of each kind: confirmed ones, unconfirmed ones that the peer started, and own starts that nobody has answered. When a group is full, the one in which nothing was decrypted for the longest time goes, but never the session chosen for sending and never the one whose message is being processed. For an own start the time of its bundle fetch counts. The groups are counted apart, so that forged first messages push out nothing but each other.

**Clock.** The ages in §5 come from this device's own clock. A stored time more than 5 minutes in the future means that the clock was wrong: the period then counts as over, and when a group is full, such a session counts as the oldest. For deletion by age, the client replaces such a time with the current one. Before it deletes anything by age, it also looks at the difference between its clock and the server's time, which it measures whenever an answer arrives. If that is more than a day, it deletes nothing by age and tells the user. Private prekeys (§4.4), skipped message keys and sessions that are not chosen are the exception, because a server could otherwise keep them alive with a false time.

### 5.6 Recovering a broken session

| | Cause | New session |
|---|---|---|
| a | three different envelopes in a row that name a listed device of an accepted contact or of the user's own account do not decrypt, or name a `session_tag` this device does not know | with the **next message the user sends** to this contact, or after a random delay of `recovery_delay_h`; at most once per peer device in 24 hours |
| b | a chain of a confirmed session is out of reach (§6.4) | as in a |
| c | a stored session fails to load, or the store was restored from an old copy (`CLIENT_SECURITY.md` §2) | before anything else is sent to that device, or after a random delay of `recovery_delay_h`; no limit |

Starts of kind a and b that no message of the user triggered count towards `recovery_per_day`, and only those. The replacement of a recovery session that expired (§5.2) does not count.

In cause a, only a message that decrypts in a **confirmed** session interrupts the row, and the row starts at 0 again after starting over. Envelopes that were already processed (same envelope id, same SHA-256 of `sealed`, or a message key already used) are acknowledged and not counted. The list of processed envelopes decides first: after many skipped keys, the ratchet can no longer tell an old message from one that is out of reach. The names on an envelope that does not decrypt are not proved, so anyone can cause a, and an immediate reaction would tell them who is a contact; that is the reason for the delay. Until the new session starts, the old one stays in use.

**Starting over.** The device sets aside all its sessions with that peer device and starts a new generation. In cause c, sessions from a restored old copy become receive-only instead: another message in them would use a key and nonce a second time.

Every type 0x01 message of the new session carries `"rs": true` in the common fields (§9.1), not only the first, which may be lost. If that session expires without an answer, every later start carries it too, until a session with this device is confirmed. If there is nothing to send, a `reset` carries it. The receiver acts on the mark once, as soon as the session is confirmed on its side: it sets aside every session with that device in which it had decrypted something before the first 0x01 of this one. The order is stored with the sessions. It also forgets, for messages without a receipt, that they were sent in own sessions that are not confirmed: the peer may have restored a store that does not hold them any more.

A session stops being set aside as soon as a message decrypts in it for the first time. A very late message can therefore bring a dead session back; that costs at most one more recovery. Making "set aside" final would be worse: the two sides could then settle on different sessions.

### 5.7 Sending again

Delivery is tracked per recipient **device**, together with the sessions in which each message was sent to it. Whenever the session chosen for sending is confirmed, and also when a new session is started or takes over from one that was set aside or deleted, the device sends in it whatever it has sent to that peer device only in other sessions:

- `text` and `media` that are not older than `message_ttl_days` and have no receipt from it;
- `edit`, `del`, `react` and `sync.*` of the same period without a receipt from it (§9.3);
- its current `hello`.

The rule looks at messages and not at generations, because a switch can also lead to an older or equal one. Every message goes once into each session, with two exceptions:

- **Peer stays away.** From the second start in a row that nobody answered, a start repeats at most `repeat_max` messages that were sent elsewhere before, the newest first. The rest goes out after the confirmation. Messages that were never sent are not affected. Otherwise one old tablet in a device list would fill its queue with repeats.
- **Lost inside a working session.** If a message has no receipt while a **later** one in the same confirmed session has had one for 24 hours, it is sent there again, at most once a day and three times in all.

A message that a full queue refused (§11.2) counts as not sent to that device and goes out after the next envelope which that queue accepts.

Sending again means a new envelope with a new message key and the same message `id`. Only a retry after a network error sends the same bytes.

Messages keep their id, and the receiver drops repeats by it (§9.1). It remembers ids for `id_memory_days`, also of messages that were deleted, so that a repeat does not bring one back: a repeat can be sent after 30 days and then wait for 30 more. The sender does not repeat a message that it has deleted for everyone, only the `del`. A message counts as received only once it did not have to be held: a copy from a confirmed session replaces one that is shown as "sender not confirmed". Repeats are receipted again, because the first receipt may have been lost (§9.3).

---

## 6. Ratchet

The Double Ratchet of v1, with **every** ratchet step mixing an ML-KEM-768 secret next to the X25519 one. There is no separate, slower post-quantum ratchet. Other differences from v1: the first chain comes directly from the handshake and not from a step against the signed prekey; the sending step is done lazily; a chain is identified by `H(part)`.

### 6.1 Step

The ratchet public part of a chain is `part = R_pub || ct_r` (2304 bytes), or the 3392 bytes of §5.4 for an accept chain, or `RA_pub` for the initial chain.

```
sending step (peer's last ratchet key is P):
  R            fresh key pair
  (ss, ct_r) = ML-KEM-768.Encaps(P.mlkem)
  RK || CK   = KDF(ss || X25519(R.x, P.x), RK, "quietly/2 ratchet-root", H(part || P_pub), 64)

receiving step (our last ratchet key is O):
  ss         = ML-KEM-768.Decaps(O.mlkem, ct_r)
  RK || CK   = KDF(ss || X25519(O.x, R.x), RK, "quietly/2 ratchet-root", H(part || O_pub), 64)
```

A receiving step happens when a message carries a `part` that differs from that of the current receiving chain and for which there is no stored skipped key. The sending step is done **lazily**, when the next message is sent, so a stored session never holds a key pair that it does not need yet.

### 6.2 Normal message, type 0x02

```
offset  size  field
0       1     version = 0x02
1       1     type = 0x02
2       2     suite
4       1216  R_pub               x25519 || mlkem768_ek
1220    1088  ct_r
2308    4     pn
2312    4     n
2316    var   ciphertext (tag included)
```

The ratchet part repeats in every message of a chain, so any single message is enough to take the step. This is what makes healing as fast as in the classical ratchet regardless of lost messages.

### 6.3 Keys and AEAD

Chain and message keys as in v1 §9.1 with the v2 labels: `mk = HMAC(ck, 0x01)`, `ck' = HMAC(ck, 0x02)`, `key || nonce = KDF(mk, Z32, "quietly/2 ratchet-msg", "", 44)`.

`AAD = AD || every byte of the message before the ciphertext`, including type, suite, keys and KEM ciphertexts.

ML-KEM decapsulation never reports an error for a wrong ciphertext; it returns a different secret. The AEAD is therefore the only check. A failed decryption MUST leave the session exactly as it was.

### 6.4 Skipped keys

A chain is identified by `H(part)`. At most `max_skip_per_chain` keys are kept per chain and `max_skipped_chains` chains, as in v1. Going over the limit no longer fails for good, which in v1 terms would leave a computer that was off for a month unable to read its phone ever again:

- **Gap in the current chain:** derive up to `max_advance` positions forward and keep only the last `max_skip_per_chain` of the keys passed over.
- **`pn` beyond the limit in a new chain:** derive what is allowed, drop the rest of the old chain, and take the step.
- **Gap above `max_advance`:** refuse the message. In a confirmed session, start over (§5.6). In any other, and for a 0x01 that would create a session, just drop it: `n` is not authenticated before the message decrypts, so a stranger could choose it.

---

## 7. Sealed sender

Hides the sender from the server, now also from someone who stores blobs for a future quantum computer.

```
e_x     = KDF(random_32 || IDK_A.x_priv || H(payload), Z32, "quietly/2 sealed-ephemeral", "", 32)
E_pub   = X25519_base(e_x)
dh      = X25519(e_x, IDK_B.x)
(ss,ct) = ML-KEM-768.Encaps(IDK_B.mlkem)

k_enc || k_nonce = KDF(ss || dh, Z32, "quietly/2 sealed-sender",
                       H(E_pub || ct || IDK_B_pub || recipient_user_id || u16 recipient_device_id), 64)
nonce = first 24 bytes of HMAC-SHA256(k_nonce, random_32 || payload)

blob  = 0x02 || suite (2) || E_pub (32) || ct (1088) || nonce (24)
        || XChaCha20-Poly1305(k_enc, nonce, payload, AAD = first 1123 bytes of blob)
```

The nonce depends on the payload, so a stuck random generator that repeats a KEM secret still does not repeat a nonce for two different messages. In that case `ct` repeats as well and the server can link the messages; the standard library offers no way to hedge ML-KEM encapsulation.

Payload:

```
offset  size  field
0       1     version = 0x02
1       16    sender_user_id
17      2     sender_device_id
19      1     session_type       0x00 pairwise, 0x01 reserved for groups
20      16    group_id           zero
36      1     msg_type           0x01, 0x02, 0x03
37      8     session_tag        picks the session without trying each one
45      4     inner_len
49      var   inner              §5.2, §5.4 or §6.2
```

Opening:

1. Check version, suite and that the blob has a bucket size. Derive the keys, decrypt, and check that `inner_len` is exactly the rest. Any failure: drop silently, acknowledge.
2. Drop the payload if `session_type` or `group_id` is not zero, if `msg_type` differs from the type byte of the inner message, or if the sender is this device.
3. Look up the session by **(sender_user_id, sender_device_id, session_tag)**, never by the tag alone. A type 0x01 message goes to §5.3.
4. Decrypt the inner message. Attribute it to the **peer identity stored in the session**, never to the fields of the payload.

Without steps 3 and 4 a real contact could put someone else's id on a message in their own session. Nothing is shown, stored or announced before step 4 succeeds.

`IDK` is long-term, so someone who later steals a device's keys and has stored its blobs learns who wrote to it. Content stays protected by the ratchet. Rotating this key is reserved (§19).

---

## 8. Padding

The framing is that of v1 §16.1: `u32 length || content || zero bytes`, inside the ratchet ciphertext, checked on removal. Buckets are for the whole sealed blob: **4, 8, 16 and 64 KiB**.

| Message | Fixed overhead with the length field | Room in its smallest bucket |
|---|---|---|
| normal (0x02) | 3548 bytes | 548 bytes in 4 KiB |
| accept (0x03) | 4636 bytes | 3556 bytes in 8 KiB |
| initial (0x01) | 4100 bytes | 4092 bytes in 8 KiB |

Normal messages with up to roughly 190 Cyrillic characters fit in 4 KiB. The copy for the user's own devices carries a wrapper, so the client picks one bucket for the message, large enough for both. The server can tell that a session is being set up, as in v1. The server MUST reject a blob whose size is not a bucket size (`invalid_payload`), which makes padding enforced and no longer a promise by the client.

---

## 9. Message content

Content is UTF-8 JSON inside the ratchet, after unpadding. It is parsed only after the sender is authenticated. Limits: 60 000 bytes, nesting depth 8, `text` at most 4000 Unicode code points and 11 000 bytes of UTF-8.

### 9.1 Common fields

```json
{ "t": "text", "id": "pVx0…22 chars", "ts": 1798800000000, "dl": "3:Ab12Cd34Ef0", "pl": "7:Zy98…", "b": "Привіт" }
```

- `t` type, `id` 16 random bytes chosen by the sender, `ts` the sender's clock. `dl` is the version and the first 8 bytes of the SHA-256 of the sender's own device list; `pl` is the same for the recipient's list that the sender used (§3.3).
- A message is identified by **(sender user_id, id)**. Replies, reactions, edits and deletions refer to that pair, as `{ "u": user_id, "id": … }`. A reference to a message outside this conversation is ignored.
- `rs: true` marks the messages of a session that was started after a failure (§5.6). It is present only then.
- An unknown `t` is shown as "this message needs a newer version" if it has `"show": true` and ignored otherwise.

### 9.2 Types

| `t` | Fields | Rules |
|---|---|---|
| `text` | `b`, `re?` | |
| `media` | `att` (1–10 pointers, §10.3), `b?`, `re?` | `voice` is a reserved pointer kind |
| `react` | `to`, `e` (one emoji, ≤ 32 bytes) or `e: null` to remove | one per user per message, latest `ts` wins, after the clamping of §9.5 |
| `edit` | `to`, `b`, `rev` | own messages only, within `edit_window_h`, at most 10; highest `rev` wins, on a tie the larger SHA-256 of `b`; the message is marked as edited |
| `del` | `to` | own messages only, at any time; the receiver drops text, attachments and search entries and leaves "message deleted" |
| `rcpt` | `k`: `dlv` or `read`, `ids` (≤ 16) | §9.3 |
| `hello` | `tok`, `ver` (the sender's contact token and its version), `name?` reserved | §11.1 |
| `ident` | | "my device list changed"; the device that publishes a list sends it to every accepted contact |
| `ack` | | empty; lets a side answer without content |
| `reset` | | empty; carries the mark `rs` when there is nothing else to send after a failure (§5.6) |
| `sync.*` | §12.4 | accepted only from the user's own devices |
| `group.*`, `call.*`, `typing` | | reserved |

`re` is such a reference plus `"q"`, the first 80 characters of the original. The quote travels with the reply because a newly linked device has no history to look the original up in. It is shown as the sender's quotation; when the original is present locally, the local copy is shown instead.

Edits, deletions and reactions for a message that has not arrived yet are kept for `message_ttl_days`, at most `pending_refs_max` per contact, and applied when it does. When there is no room, the oldest goes. A newly linked device has no history, so most of them refer to messages that never come; `del` has a place of its own, because a lost one would show a deleted text. All get a receipt. One that refers to a message which this device deleted is not kept.

The edit window compares the `ts` inside the two contents, which both come from the sender. The server's times would refuse an honest edit that was delayed or sent again (§5.7). So the sender's own client enforces the window; the receiver checks the two times and always shows the mark "edited". "Own messages only" is checked against the **authenticated sender account**, never against a field in the content.

### 9.3 Delivery status

Status comes from end-to-end receipts. The server-side receipt tokens of v1 §12.16 are removed: a client that asks for a batch of its receipt tokens shows the server, from one address, which recipients its messages went to.

| State | Meaning |
|---|---|
| sending | not accepted by the server yet |
| sent | the server took it for at least one of the recipient's devices; with the intro token this is no promise (§11.2) |
| delivered | a device of the recipient decrypted and stored it |
| read | not in the first version |

Delivery receipts go only to accepted contacts and own devices. For `text` and `media` they are sent in batches after a random delay of up to `receipt_delay_max_s`, or spread over `receipt_spread_s` when many became due at once after unlocking. A receipt goes to the device that sent the envelope; that device tells the user's other devices with `sync.rcpt`. Only receipts that came from a **contact's** device for `text` and `media` are passed on. A receipt from an own device never changes the status that is shown, and is never passed on. Nothing that failed gets one. When the user accepts a request (§9.6), the texts that it contained get theirs.

`edit`, `del`, `react` and `sync.*` get receipts too, so that a change of session does not repeat a month of them (§5.7). The interface does not show these.

- **Own devices** get a receipt for every `sync.*`, in batches like those for `text`.
- **Contacts** get the ids of `edit`, `del` and `react`, and of every repeat, along with the next `rcpt` that goes out for a new `text` or `media` anyway. If there is none, one goes out for them after a random time of up to `quiet_receipt_h`. If that time ends while the app is locked, a new random delay of up to an hour starts at the next unlock. An immediate receipt would let a contact probe silently when a phone is active.

A receipt says that the message is dealt with for good: applied, kept for a message that has not arrived yet (§9.2), or without effect, such as an `edit` with a lower `rev`.

Read receipts are defined for later. The first version neither sends nor shows them; when they come, they are mutual and off by default.

While the recipient's app is locked nothing is decrypted, so a message stays at "sent" until they unlock.

### 9.4 Deletion is a request

A receiver's client honours `del`. A modified client, a screenshot or a backup does not. The interface MUST NOT promise more than that.

### 9.5 Ordering

Display order is by local receive order within a conversation with `ts` shown. A `ts` more than 5 minutes ahead of the server time of the envelope is shown as the server time.

### 9.6 Message requests

Writing to someone makes them an accepted contact on the writer's side. A first message from an account that is not an accepted contact goes to requests: only `text`, `hello` and `del` are processed, with no receipts, no attachments and no clickable links. `hello` is stored with the request and used only after acceptance. The user accepts, deletes or blocks. Accepting sends `hello`. Until then the sender can send text only. At most `requests_max` requests are kept; the oldest unread go first.

---

## 10. Attachments

Photos and files use one mechanism: the sender encrypts once, uploads once, and sends each recipient device a pointer with the key inside a `media` message.

### 10.1 Encryption

```
K      = 32 random bytes, new for every upload
k      = KDF(K, Z32, "quietly/2 attachment", "", 32)
data   = u64 plaintext length || plaintext || zero bytes up to PadLen
chunks = data split into 65536-byte pieces
ct_i   = ChaCha20-Poly1305(k, nonce = 11-byte big-endian i || last, piece_i)       last = 0x01 on the final piece, else 0x00
object = ct_0 || ct_1 || …                                     each 16 bytes longer than its piece
digest = SHA-256(object)
```

This is the STREAM construction with the same chunk size and nonce layout as the `age` file format. The `last` flag detects truncation. A chunk is released to a decoder only after its tag verifies, and a file is marked complete only after the whole digest matches.

`PadLen` is Padmé applied to `8 + plaintext length`, with a floor of 32 KiB. It leaves the server with a coarse size instead of an exact one, for a few percent more data. On opening, the length field MUST fit the data, equal the pointer's `size`, and be followed only by zeros.

### 10.2 Server storage

The object is uploaded in parts of `att_part_bytes` (512 KiB), which fits the 1 MB body limit in the checked-in nginx configuration and lets an interrupted upload continue.

| Call | Authorised by | Notes |
|---|---|---|
| `POST /v2/attachments` | recipient's **contact** token (§11) | `{ "recipient", "size", "write_hash" }` → `{ "id", "parts" }`; `id` is 32 random bytes from the server |
| `PUT /v2/attachments/parts/{n}` | `X-Quietly-Write-Key` | `n` counts from 0; exact part length; repeating a part replaces it until completion |
| `GET /v2/attachments/parts` | write key | which parts are there, to resume |
| `POST /v2/attachments/complete` | write key | checks that every part is there; repeating it is allowed; later parts get `409` |
| `GET /v2/attachments` | the unguessable `id` | `Range` supported; unknown, unfinished and expired all give `404` |
| `DELETE /v2/attachments` | write key | used when the sender deletes the message for everyone |

The object id travels in the header `X-Quietly-Object`, not in the path, because paths end up in access logs and the id is the right to download. `write_hash = SHA-256(write key)`; the write key is 32 random bytes that the sender keeps and passes to its own devices.

- `size` MUST be a length that §10.1 can produce and at most `att_max_bytes`. This makes padding enforced here as well.
- A part is written to a temporary file, synced and renamed under a lock on the object. A finished object never changes.
- Parts have their own limit by bytes and their own read timeout. They do not count as ordinary requests, so a large file does not block the sender's messages.
- Received bytes are charged to the recipient's daily and live quotas and to the source address, each address getting at most a quarter of a recipient's daily quota (counted as in §11). Unfinished uploads are limited per recipient and per source address (§17); one counts against the recipient only for 30 minutes after its last new part, so that empty requests do not block attachments for a day.

Nothing here is signed by the sender, for the same reason that message submission is not. An upload tied to an account and then downloaded by another would tell the server who is talking to whom. The server learns that an object was uploaded for a recipient, its padded size and the addresses involved.

The object row holds `SHA-256(id)` and not the id, which is the right to download, recipient account (for the live quota), size, `write_hash`, creation and expiry. Objects live for `att_ttl_days`, unfinished ones for `att_unfinished_h`. Files are stored on disk outside the database, named by the same hash.

**Own devices get their own object.** If the sender's computer downloaded the object that was uploaded for the recipient, the server would see one object fetched by both sides. The copy in `sync.sent` therefore points to a second upload, under the sender's own contact token, with a new key, after a delay. The app may postpone it until Wi-Fi.

### 10.3 Pointer

```json
{ "k": "img", "id": "…", "key": "…", "sha": "…", "size": 284113, "exp": 1802688000000, "mime": "image/jpeg",
  "w": 1536, "h": 2048, "th": "ThumbHash, ≤ 32 bytes" }
```

`size` is the plaintext length; the receiver computes the object size from it and refuses anything else. `exp` is when the server deletes the object, so that the client can show it. `k` is `img` or `file`, with `name` (≤ 255 bytes) for files. `voice` and `video` are reserved. The preview is a ThumbHash inside the message, so a message with one photo and a caption of up to about 45 Cyrillic characters keeps the size of a text message, and no thumbnail is uploaded.

### 10.4 Sender rules

- **Photos are decoded and encoded again**, never copied: rotate by EXIF, scale to at most 2048 px on the long side, write JPEG. Location, camera model, time, serial numbers and embedded thumbnails are gone because the original bytes are gone. No file name is sent.
- "Send as file" keeps the original bytes. The client says that hidden data such as location stays in the file.
- Delete the plain temporary copy right after encryption.

### 10.5 Receiver rules

- Automatic download only from accepted contacts, only `img`, up to `att_auto_max`.
- Ignore the declared type. Detect JPEG, PNG or WebP by content, refuse more than 50 megapixels before decoding, and decode with the platform decoder. SVG and everything else is a file.
- Opening a file in another app is always a user action, with a warning for installable and executable types. File names are stripped of path separators, control and direction-override characters.
- Keep the **encrypted** object on disk and the key in the encrypted database. Erasing the database key erases the photos too.

---

## 11. Delivery tokens and abuse limits

In v1 the single delivery token is handed to anyone who asks, so rotating it does not stop a spammer. v2 has two, both per account:

| | Intro token | Contact token |
|---|---|---|
| Who has it | anyone who looks the account up | accepted contacts, sent inside the encryption (`hello`) |
| Server stores | the token | only its SHA-256 and a version number |
| Allows | sealed blobs up to 16 KiB, no attachments | everything |
| Also needed | a proof of work per blob (§11.2) | |
| Limits | `intro_per_hour` per account, `intro_queue_max` per device | `contact_per_minute` per account, `contact_queue_max` per device |

The two queues are counted separately, so spam through the intro token cannot push out messages from contacts. Of each rate, one source address may use at most a quarter, so a single address cannot use it up. This is counted in memory under a keyed hash with a key that changes daily. No address is ever stored with an envelope or object, so queue sizes have no such share. All contacts share one contact token: one token per contact would give the server a stable pseudonym for each sender.

### 11.1 Handing out and rotating the contact token

- `hello` is sent with the first message to an accepted contact, with the first reply after accepting, and whenever an envelope from an accepted contact arrives that the server marked `"tier": "intro"`. It is repeated only if the intro envelope's `server_ts` is later than our last `hello` to that device, and at most once per device in 24 hours, so that a server that marks everything `intro` cannot make two clients answer each other forever.
- A sender whose contact token is rejected tries the intro token with proof of work once, in the same session.
- The receiver keeps the token with the highest `ver` and remembers which device it came from. When that device leaves the signed list, the stored `ver` no longer counts, and the next `hello` from a listed device wins whatever its `ver`. Otherwise an infected computer could leave a useless token with the highest number behind. Own devices do the same with `sync.contact`.
- `PUT /v2/account/contact-token` takes the hash and `ver`, and succeeds only if `ver` is higher than the stored one by at most 1000, or if both are equal to what is stored. The intro token has a `ver` under the same rule; both start at 1, and a replaced intro token stops working at once. `GET /v2/account/state` tells an active device the current `ver`. Own devices learn it through `sync.contact`.
- **Blocking someone** and **removing a device** rotate the token. The old one stays valid for `token_overlap_days`, so that contacts are not cut off. The server keeps the 16 newest replaced tokens of that time, counted by number and not by version, since versions may jump. A blocked person's messages are dropped after decryption from the first moment; what remains for them in that time is the ability to waste quota. If they do, "stop now" ends the overlap: `stop_previous` in `PUT /v2/account/contact-token`, which may also be sent with a repeat of the current version, makes every earlier contact token invalid at once.
- The new `hello` goes out with the next real message to each contact, and to the rest one by one over `token_spread_h` in random order. Sending it to everyone at once would show the server the whole contact list. `ident` is sent the same way.

### 11.2 Proof of work for first contact

An intro submission carries `pow = { "ts", "nonce" }` such that

```
SHA-256("quietly/2 intro-pow" || 0x00 || u64 ts || recipient_user_id || u16 recipient_device_id || SHA-256(sealed) || u64 nonce)
```

has `intro_pow_bits` leading zero bits and `ts` is within 10 minutes. A client refuses a server that asks for more than the maximum in §17, since this work is done for every message. The server remembers accepted blob hashes for that time and answers a repeat with the same result. It costs an honest sender a fraction of a second per device and makes filling somebody's small allowance expensive. It does not make it impossible.

`POST /v2/messages` keeps the v1 rule of one undistinguished error for every recipient-side failure, with one exception for holders of the contact token. Source addresses are metered per IPv4 address or IPv6 /64 as now. **Full queue.** A sender with a valid **contact** token gets `queue_full` if the contact queue is full. With the intro token the answer is the same `202` as for a stored message, an id and a time included; only the gap marker counts it. Everybody has that token, and any other answer would let a stranger fill the small queue and watch for the moment when the phone empties it. An honest sender repeats the message by §5.2 or §5.7. If another device of the contact took the message, the sender does not retry for the full one at once (§5.7). If none did, the message stays marked as not sent and is tried again with growing waits, at most once a day in the end, until `message_ttl_days` have passed. A type 0x01 message older than `unanswered_session_h` is not retried as it is; its content goes out again as §5.2 and §5.7 say. With the intro token every attempt needs a new proof of work.

The device learns from `gap` in `GET /v2/messages` that messages were refused: an id, the number refused in the contact and the intro queue, and the time of the first and the last. It tells the user. The marker comes again until an ack names its id, and stays if more were refused since.

### 11.3 Quiet envelopes

Every envelope has a field `quiet`. A sender sets it for everything except `text`, `media` and future calls. Quiet envelopes wait for the next wake or connection and do not wake a locked phone. Without it a delivery receipt would produce "New message". The price is that the server can tell service traffic from messages (§18).

---

## 12. Linking a second device

Wave two in the implementation, but everything above already depends on its formats.

### 12.1 Flow

`N` is the new device and `P` is the primary device. The mailbox has four fields, each written once: offer, hello, reveal, grant.

1. `N` creates its `DSK`, `IDK`, a one-time link key `LK` (X25519 + ML-KEM-768), a random `link_id` (16 bytes), `link_secret` (32 bytes) and `r_N` (32 bytes). `offer = suite || LK_pub || DSK_pub || IDK_pub || H(r_N)`. It stores the offer.
2. `N` shows a QR code:

   ```
   0x02 || link_id (16) || link_secret (32) || offer_hash (32) || 1+n host || 1+n device name
   offer_hash = LH("quietly/2 link-offer", link_id || offer)
   ```

   as base64url text without padding. `link_secret` and the device name never go to the server. The name is 1 to 64 bytes of valid UTF-8 with at least one letter, digit, punctuation mark or symbol (categories L, N, P, S, but not the blank letters U+115F, U+1160, U+3164 and U+FFA0), without control characters (category Cc) and without U+061C, U+200E, U+200F, U+2028 to U+202E and U+2066 to U+2069, which break lines or change the direction of text. `P` refuses a code that breaks this.
3. On `P` the user opens Settings → Linked devices → Link, enters the PIN, and scans. A computer that is the primary uses its camera or lets the user paste the text in the same screen. `P` refuses a code for another server, fetches the offer and compares the hash. It shows the device name, quoted and shortened because the other side chose it, and says what linking means.
4. `P` stores the **hello**, which says only who it is. It makes one hello per code and repeats only identical bytes. If another hello is already there or the mailbox fails, `P` cancels, says that somebody else may have used the code, and needs a new one:

   ```
   (ss, ct)  = ML-KEM-768.Encaps(LK.mlkem);  E = fresh X25519 key pair
   k1 || k2  = KDF(ss || X25519(E, LK.x) || link_secret, Z32, "quietly/2 link-grant",
                   H(E_pub || ct || LK_pub || offer_hash), 64)
   hello     = E_pub || ct || nonce || XChaCha20-Poly1305(k1, nonce, who, AAD = offer_hash)
   who       = user_id (16) || AIK_pub (1984) || 1+n username || 1+n host
   ```

5. Only after it has the hello and has saved that fact, `N` stores **reveal** = `r_N`. It answers **one** hello. If the mailbox shows another one later, `N` cancels: the digits are safe only because `r_N` is unknown to whoever makes the hello. `P` checks it against the offer. Both screens show the same six digits: the first 32 bits, modulo 10^6, of `LH("quietly/2 link-confirm", offer_hash || H(hello) || r_N || link_secret)`. `N` also shows the username. The user confirms on **both** that they match.
6. After the confirmation `P` publishes list `n + 1` with `next_device_id` and the new record (§3.3) and then stores the **grant**:

   ```
   grant = nonce (24) || XChaCha20-Poly1305(k2, nonce, u32 length || content || zeros, AAD = offer_hash || H(hello))
   ```

   `content` is a UTF-8 JSON object with what §12.2 lists, at most 262 100 bytes. The zeros fill the whole grant up to the next multiple of 32 KiB; otherwise its size would show the number of contacts. `H(hello)` is over the whole stored hello.
7. `N` checks that the list is signed by the `AIK_pub` from the hello, that the chain of §3.1 holds, and that the list contains its own record with both keys unchanged and not as the primary. It uploads its first manifest, signed with its own `DSK`. Until then the server answers a bundle request for it with `device_not_ready`.
8. The server tells the account's devices. Each shows a notice that stays until dismissed; only `P` knows the name, the others show the number. If the list was published but the grant could not be stored, `P` removes the device again.

Nothing that an intruder could use leaves `P` before the digits are confirmed. Someone who photographed the QR code can put a hello of their own into the mailbox first; because `r_N` is revealed only afterwards they cannot aim for matching digits and have one chance in a million. Cancelling deletes the mailbox (`DELETE /v2/link`).

### 12.2 Grant

`device_id`, both tokens with versions, blocked accounts, settings that are not device-specific, and for each contact `user_id`, username, `aik_fp` (§3.4) and list version as pins. If `aik_fp` differs from a pin that a device has already, the versions are not compared; it fetches the identity and follows the chain from its own pin. Everything else comes first and then as many contacts as fit, which is about 800; the rest follows through `sync.contact`. **Not** the private account key, **no** messages, sessions or attachment keys. History on `N` starts at linking, as decided.

After a restore on a fresh installation (§3.5) another own device sends the same content through `sync.contact`; without one, the contact list starts empty, and the device sets a new contact token with the version 100 after the one in `GET /v2/account/state`.

### 12.3 Protection against a tricked scan

Attackers have put Signal's device-linking QR codes behind fake group invites, in Ukraine among other places. Therefore: the link payload is not a URL, no link or system camera can open the linking screen, and a link code scanned anywhere else in the app is refused. The PIN is asked every time. The mailbox lives for `link_ttl_min`, and each of its fields is written once. Offer, hello and reveal hold at most 16 KiB each and the grant `link_max_bytes`. Mailboxes live in memory only, and clients look every 2 seconds. If a user is tricked all the same, the intruder gets messages until the device is removed, but not the account key.

### 12.4 Own messages on own devices

Devices of one account have ordinary pairwise sessions with each other. For every message sent, the device also sends its own devices:

```json
{ "t": "sync.sent", "id": "…", "ts": …, "dl": "…", "peer": "user_id", "c": { the original content without id, ts, dl and pl } }
```

`sync.sent` copies `text`, `media`, `react`, `edit` and `del`, and nothing else; it cannot contain another `sync.*`. Also `sync.read` (read up to), `sync.contact` (accepted, blocked, pins, contact token with version, write keys of attachments), `sync.rcpt` (ids that were delivered, in batches) and `sync.del` (deleted for me). `sync.*` is accepted only from a device in the user's own current list.

Own copies go out after a random delay of `self_copy_delay_s`, each in its own request. Otherwise an anonymous submission for the recipient followed at once by one for the sender's own device would name the sender. This blurs the link and does not remove it (§18).

---

## 13. Registration

The server operator decides who can create an account. The setting affects `POST /v2/accounts` and nothing else: existing accounts, linking, identity reset and messaging work in every mode.

| Mode | New accounts |
|---|---|
| `open` | anyone, after proof of work |
| `invite` (**default for a new server**) | with a valid invite, after proof of work |
| `closed` | nobody, unused invites included |

The client reads the mode from `GET /v2/server` before it asks for a username or starts the proof of work. v1 registration is switched off in the same release that adds `/v2/accounts`; otherwise it would remain a way around the setting.

### 13.1 Invites

- A code is 16 random bytes, shown as 26 base32 characters (Crockford alphabet, the two spare bits zero) plus two check characters, in groups of four. The check characters are the first 10 bits of `LH("quietly/2 check", bytes)`, and the client verifies them so that a typing error never reaches the server. The recovery code (§3.5) uses the same scheme.
- The operator can also hand it over as a QR code or as `quietly-invite:<server>#<code>`. The code follows `#` and is never part of a request URL. The client shows the server name before it continues. Another app on the phone can register for the same link scheme, so a QR code or typing is the better way.
- Defaults: one use, 7 days. Limits: up to 100 uses, up to 90 days.
- The server stores `SHA-256(code)`, a random public id for the operator, uses left, expiry and an optional label. A fast hash is enough because the code has 128 bits. It does not store who used an invite or when, and deletes the row in the same transaction that uses it up. A label is free text for the operator; the command warns against names, because a label next to the day an account was created says who was invited.
- There is no shared registration password. It would leak, and it could not be withdrawn from one person.

### 13.2 Operator commands

Invites and the mode are managed by a command that runs next to the server and talks to its database. There is no administrative HTTP endpoint, so there is none to attack.

```
quietly-server admin registration show | open | invite | closed
quietly-server admin invite create [--uses 1] [--expires 7d] [--label TEXT]
quietly-server admin invite list
quietly-server admin invite revoke <id>
```

The mode is stored in the database and takes effect on the next request without a restart. `create` prints the code once to standard output. `list` and `revoke` work by id, so a code never has to be typed into a shell.

### 13.3 Creating an account

Checks run in this order: request shape and size; mode (`registration_closed`); proof of work; signatures and the consistency rules below; then, in one transaction, invite and username. The invite is read only after the proof of work, so guessing costs work on every try, and no slow check runs while rows are locked.

The body carries `username`, `pow`, `invite?`, `aik`, the device record, device list 1 with its signature, the first manifest with its signature and keys, the intro token and the contact token's hash with `ver` = 1. There is no stored list yet, so the keys come from the body: `user_id` derives from `aik`; the list has version 1, one device with id 1 marked primary, the requested username and this server's host; the record hash matches; the list verifies under `aik`; the manifest and the HTTP request verify under the record's `DSK`; `X-Quietly-Device` names the same device.

One error, `invite_invalid`, covers a missing, unknown, expired, revoked and used-up code. If the username is taken, the transaction rolls back and the invite is not spent:

```sql
UPDATE invites SET uses_left = uses_left - 1
 WHERE code_hash = $1 AND uses_left > 0 AND expires_at > now() RETURNING id
```

The code travels in the request body only, as its 16 bytes and not as the text with check characters. In mode `open` it is ignored and not used up. The server MUST NOT log request bodies, and the error and log line contain neither the code nor its hash.

If the outcome of a registration is unknown, the client asks for `GET /v2/identity/{its own user_id}` before anything else. If its own device record is there, registration succeeded. A retry without that check would fail with a misleading error, since the proof, the invite and the username are already used.

### 13.4 Proof of work

The challenge is now issued by the server, which closes the stockpiling gap of v1 §4.3. `GET /v2/server` returns `challenge = u64 issued_at || 16 random bytes || HMAC-SHA256(server secret, issued_at || random)`. The client searches for `nonce` such that `SHA-256("quietly/2 pow" || 0x00 || challenge || username || 0x00 || nonce)` has the required leading zero bits. `nonce` is a decimal number in ASCII and `challenge` is hashed as raw bytes. The server keeps no state for issued challenges. Solved ones are recorded in the database until they expire, in a transaction of their own that is committed before any later check, so a proof is spent even if the invite turns out wrong, and the server secret lives there too, so a restart opens no replay. The response is `no-store`, and the client fetches it only after username and invite are entered. Difficulty is at most 26 bits, so that a slow phone finishes within `pow_window_ms`.

### 13.5 What this setting is not

It limits who can have an account here. It does not stop people on other servers from writing to local users once federation exists; that is the trust list's job (§16). It does not hide usernames: lookups stay unauthenticated, because signing them would tell the server who looks for whom.

---

## 14. HTTP, WebSocket and push

### 14.1 Request signatures

As v1 §5 with three changes: the signature is composite (`ctx = "quietly/2 request"`, 4498 characters in `X-Quietly-Signature`), the canonical string starts with the suite and the server's host name, and the device is checked against the current signed list (exceptions, where the key comes from the body: `POST /v2/accounts`, and restore and reset from a new device).

```
canonical = "0201" || "\n" || HOST || "\n" || METHOD || "\n" || PATH || "\n" || TIMESTAMP || "\n" || NONCE || "\n" || SHA256_HEX(body)
```

No two requests may share one canonical string. Therefore both sides refuse a HOST with upper-case letters, a METHOD that is not upper case, a PATH with anything but printable ASCII without spaces, and a NONCE that is not the canonical base64url form of 16 bytes (22 characters). PATH includes the query string, as in v1.

The server checks timestamp, device and Ed25519 before ML-DSA, and records the nonce only after both verify. Nonces are kept in memory, so after a restart a request can be repeated while its timestamp is still valid. HOST is the lower-case host, with the port if it is not 443, of the address the **client was set up with**, never of something a server reported. The server has a list of names it accepts. This keeps one server from replaying a request to another. The host name in the account's first list must be the HOST of the registration request and stays for the life of the account. A server that is reached under two names therefore has accounts of two hosts, and a client refuses an identity whose list names another host than the one it asked. The header fits nginx's default 8 KB header line and the server's 32 KB header limit.

### 14.2 Endpoints

| Endpoint | Auth |
|---|---|
| `GET /v2/server` | none; suites, registration mode, proof-of-work parameters, VAPID key, limits |
| `POST /v2/accounts` | proof of work, invite if required, signed by the new device |
| `GET /v2/users/{username}`, `GET /v2/identity/{user_id}` | none; username, `user_id`, `AIK`, reset statements, signed list, records, intro token |
| `GET /v2/identity/{user_id}/devices/{id}/bundle` | none; §4.3 |
| `PUT /v2/device-list` | active primary device plus `AIK` signature; adds and removes devices (§3.3) |
| `PUT /v2/devices/self/prekeys` | device; manifest, signature and keys |
| `PUT /v2/account/intro-token`, `PUT /v2/account/contact-token` | device; the second takes only the hash and version |
| `POST /v2/account/restore`, `POST /v2/account/reset` | the device's own `DSK` plus `AIK` signature (§3.5, §3.6) |
| `GET /v2/account/state` | device; versions and hashes of tokens and list, `manifest_id`, key hash, whether push is active, start counter |
| `DELETE /v2/account` | device plus the signed statement of §3.7; username hold as in v1 §12.17 |
| `POST /v2/messages` | delivery token, proof of work with the intro token; fields `recipient`, `sealed`, `quiet`, `pow?` |
| `GET /v2/messages`, `POST /v2/messages/ack` | device; envelopes add `tier`; ack takes up to 100 ids |
| `/v2/attachments…` | §10.2 |
| `PUT, GET /v2/link/{field}`, `DELETE /v2/link` | the unguessable `link_id` in a header, per-address limits |
| `PUT /v2/devices/self/push`, `PUT /v2/devices/self/wake` | device |
| `GET /v2/ws` | device |
| `GET /v2/wake` | wake token (§14.3) |

New error codes: `registration_closed` (403), `invite_invalid` (403), `list_conflict` (409), `device_not_ready` (409), `suite_unsupported` (400), `storage_full` (507), `queue_full` (429, §11.2), `conflict` (409: a token version or manifest id that does not follow the stored one, an account key already in use, an attachment part after completion or a completion with parts missing, a link field that was written already or comes too early, a wrong push activation value), `not_found` (404: no such path, object or link field). `delivery_token_invalid`, `prekeys_low`, `POST /v1/devices`, the receipt endpoint and the WebSocket frame `spk_rotate` have no v2 counterpart; clients rotate by their own clock (§4.2). The JSON bodies are written down in `api/v2/HTTP.md`, which comes with the server code. Where the two differ, this document is right. The rest of v1 §14 stays.

Every write that carries a version or a hash can be repeated with identical bytes and then returns success, because a response can be lost. For restore and reset the server first compares account key and list with the stored ones. If both are identical and the request is signed by the stored primary device, it answers like the first time, with the same token versions, and changes nothing; statements are not checked against the stored key then. Without that signature it refuses: key and list are public, and the answer names token versions. A reset with an unknown outcome is repeated unchanged and never replaced by another one.

**Start counter.** After each start and each new connection, and once an hour while it runs, before it sends the next message, a device raises a counter in its database, commits it, and asks `GET /v2/account/state?start=N`. The server stores the highest value and answers with the one it had **before**. The counter is raised before **every** attempt, and an answer to an earlier attempt is ignored; otherwise a retry after a lost answer would find its own value. If the server's value is not lower than the one sent, the local store is an old copy; the client sets its counter above the server's value and treats all its sessions as in §5.6, cause c, with a `generation` 1000 higher.

This does not catch a copy that is less than an hour old and was taken within one connection. Such a copy repeats message keys and nonces. The sealed layer (§7) has fresh keys for every envelope, so neither the server nor the network sees the repetition; the recipient could, and knows both messages anyway. It becomes a real leak only together with the recipient's `IDK`. A random salt in every message header would close this as well and is a candidate for the next suite.

**When the server went back.** An operator may have to restore a backup that is some days old. Then removed devices and replaced account keys would be valid again, and an account that was reset in those days could be lost.

- **Journal.** The server appends every accepted change of an account to a file that is not part of the database: registration, list, restore, reset and deletion with all their signed parts, and tokens with their versions: the intro token itself, and the contact token's hash. Each entry is on disk before the answer goes out. After a database restore the server applies the journal **before** it accepts requests, and checks every signature again, but not how old a deletion or a list is. Tokens have no signature: whoever can write to the file can change them, but cannot take over an account. Every entry for a list or a token names the account key under which it was made, because numbers go on only under one key. Entries are dropped after `journal_keep_days`, which is also the greatest age of a backup that can be restored without loss. Invites are left out, since the file would show who used which, and so are prekeys, since one-time keys would be handed out twice. If an entry cannot be written, the change is not answered with success, and the server gives `internal_error` for that account until it is. `docs/OPERATING.md` says how to keep it on another disk.
- **Noticing.** If the journal is lost too, the devices repair the account as far as they can. `GET /v2/account/state` names versions and hashes of list, account key, tokens and the `manifest_id`. A device that is refused as unknown or revoked, or because of a wrong signature, fetches `GET /v2/identity/{its own user_id}`. If the list there is older than its own, or the key is an earlier one of its own chain, the server went back; the device then erases nothing and asks nothing.
- **Repairing.** Every own device keeps all reset statements of the account, the current list and the records in it. All of that is public, no private key of an earlier device is needed. The primary then makes **one** call: `PUT /v2/device-list` if the server has the same account key and names this device as the primary, and otherwise `POST /v2/account/restore` with the reset statements that the server lacks (§3.5), its **current** list with its signature, and records and tokens as §3.5 says. It does not change the list for this. Other devices wait and try again.
- **Prekeys and waking.** With or without the journal, every device, the primary included, uploads a new manifest if the server has none or a lower `manifest_id`, once per incident, and sets push and wake token again if they are missing. An upload with an unknown outcome is repeated unchanged.
- **Tokens.** If the server has a lower version, the primary sends both tokens again, and without a working primary any device that knows a higher one, with `stop_previous` if it was set. If the server has the same version with another hash, the device makes the next version.
- **What stays lost** without the journal: an account that was registered after the backup, and one that was reset after it and has no own device left that holds the statements. If a linked computer is left, the code can be entered there; on a new phone it is not enough. Lost is also an account whose earlier key somebody used for a **reset** or a **deletion** before the owner's device repaired it, the owner with an old code included (§3.6).

Delivery is at-least-once as in v1. A client acknowledges an envelope only after the decrypted message and the new session state are committed in one database transaction.

### 14.3 Waking a locked phone

A locked app holds no keys, so it cannot sign a request. It does hold a **wake token**: 32 random bytes whose hash the device registered while unlocked. `GET /v2/wake` with that token in the header `X-Quietly-Wake-Token` opens a WebSocket that carries one frame, `{"type":"wake"}`, and nothing else. It cannot fetch, acknowledge or count messages. There is one socket per token, and a new one replaces the old. The token dies with the device or when a new one is registered.

The server sends a wake when an envelope that is not `quiet` arrives, and then none until every message in it that is not quiet has been acknowledged, apart from reminders after 15 minutes, 1 hour and 6 hours. A new round starts 30 seconds after an acknowledgement that leaves such messages in the contact queue, and, once the last reminder is over, when such a message arrives or a new wake connection finds some waiting. Otherwise a phone that was stopped halfway could stay silent for good. For the intro queue it sends at most one wake per hour and no reminders; what arrives within that hour causes one wake at its end. A burst of messages therefore looks like one event to a push provider.

The **server** sends the pings on this socket, so that the phone can sleep between them. It also pings right after a wake and repeats the wake on the next connection if no answer came; a wake may therefore come twice. A device with an open `/v2/ws` is woken only if it does not acknowledge within 30 seconds. A client therefore closes that socket with a close frame before it locks; one that just disappears counts as connected for up to 90 seconds.

### 14.4 UnifiedPush

If the user has a UnifiedPush distributor, the same wake goes there and no socket is held. Current UnifiedPush requires Web Push: the device registers endpoint, `p256dh` and `auth`, and the server sends RFC 8291 `aes128gcm` messages with VAPID (RFC 8292), `Urgency: high`, a fixed `Topic`. That encryption is classical, which is acceptable because the content is either the constant above or a one-time random value: the endpoint is activated only after the app returns such a value that the server sent through it, as `activation` in a repeat of `PUT /v2/devices/self/push`. `GET /v2/account/state` says whether push is active, so that the app notices when the provider has dropped the endpoint. If the distributor changes the endpoint while the app is locked, the app falls back to its own wake socket and registers the new one at the next unlock. The address rules of v1 §12.12 stay. FCM is not used.

---

## 15. Agility and downgrade

- **One suite per version.** A change of algorithms is a new suite number that replaces all of them together. Individual algorithms are never negotiated.
- **Suites are announced in signed data.** The suite is inside the device record, device list and manifest. What `GET /v2/server` says about suites is information and is never used to choose one.
- **The suite is bound:** in every KDF context, in the transcript, in the associated data of messages, in device records, list entries and manifests, and in request signatures.
- **No going back.** A client remembers the highest suite seen from each contact device in a signed list and refuses a lower one. A client build has a minimum suite, raised in a release. There is no v1 code path.
- **Moving to a new suite:** a device publishes a second record with the same `device_id` and the new suite, and the signed list has an entry for each; peers move session by session, and the old suite is dropped by raising the minimum. The safety number depends on `aik_alg` and not on the suite, so it stays. Replacing the algorithms of `AIK` itself is an identity reset for contacts.
- **Later options that fit:** a transcript signature in the first message, ML-DSA-87, a different KEM, or a sparse ratchet if 4 KB per message becomes a problem.

---

## 16. Federation

The v1 gateway wrote into v1 queues and goes away with them, so federation is off until it is built on v2. It then stays inbound-verification-only, with the same gaps as in `docs/FEDERATION.md`. For v2:

- Server keys, the trust service key, server certificates and server-to-server requests use the composite signature with `ctx = "quietly/2 s2s"` and distinct leading type bytes for certificate and request.
- The signed request covers what it covers now and adds the recipient's server name and the token tier.
- A gateway applies §11 to federated deliveries: intro and contact limits, queues, bucket sizes.
- Registration mode is local. The trust list does not publish it.
- Attachments are fetched from the server they were uploaded to, which is the recipient's. Letting a client upload to a foreign server shows that server its address. Solving this with a gateway relay is a requirement before federation ships; the pointer has a reserved `host` field. The same holds for identity lookups, which a stranger could otherwise use to make a client contact a server of their choice.

---

## 17. Parameters

| Parameter | Value |
|---|---|
| `max_devices_per_account` | 5 |
| `list_refresh_days` | 30 |
| `spk_rotation_days`, `spk_grace_days` | 3, 3 |
| `otpk_batch`, `otpk_window_h` | 32, 24 |
| `manifest_max_age_days` | 45 |
| `unanswered_session_h` | 24, from the bundle fetch |
| `otpk_keep_h` | 48 |
| `max_skip_per_chain`, `max_skipped_chains`, `max_advance` | 1000, 5, 20 000 |
| `max_sessions_per_device` | 5 of each of three kinds, §5.5 |
| `held_max`, `acks_per_day` | 200 per session, 20 per peer device; §5.5 |
| `max_resets`, `journal_keep_days` | 256, 90 |
| account changes per day: lists or changes of each token by one device; lists and restores under one account key; restores among them; changes of each token; resets and repairs with statements | 100; 300; 100; 1000; 10. Deletions are not limited |
| blob sizes | 4096, 8192, 16384, 65536 bytes |
| `incoming_lookups_per_hour`, `requests_max` | 20, 100 |
| `recovery_delay_h`, `recovery_per_day` | 1–12, 10 |
| `message_ttl_days`, `id_memory_days`, `repeat_max` | 30, 61, 20 |
| `pending_refs_max` | 100 for `edit` and `react` together, 1000 for `del`, per contact |
| `edit_window_h` | 24 |
| `receipt_delay_max_s`, `receipt_spread_s`, `quiet_receipt_h` | 3, 120, 24 |
| `self_copy_delay_s` | 2–20 |
| `att_max_bytes` | 100 MiB encrypted |
| `att_part_bytes` | 524288 |
| `att_ttl_days`, `att_unfinished_h` | 45 (longer than a message can wait), 24 |
| `att_auto_max` | 10 MiB |
| attachment bytes per recipient account: per day, stored at once | 2 GiB, 5 GiB |
| attachment bytes per source address per day | 2 GiB |
| unfinished uploads: per recipient account, per source address | 40, 10 |
| attachment storage for the server | operator setting, `storage_full` above it |
| `intro_per_hour`, `intro_queue_max`, `intro_pow_bits` | 120 envelopes per account, 200 per device, 18 (max 22) |
| `contact_per_minute`, `contact_queue_max` | 300 envelopes per account, 5000 per device |
| `token_overlap_days`, `token_spread_h` | 7, 24 |
| `link_ttl_min`, `link_max_bytes` | 5, 256 KiB |
| invite uses, lifetime | 1 (max 100), 7 days (max 90) |
| registration proof of work: bits, `pow_window_ms` | 20 (max 26), 300 000 |
| wake socket: server ping, idle timeout | 4 min (to be measured on a phone), 15 min |

Values not listed keep their v1 value. The v1 parameters for the delivery token, `recipient_messages_per_minute`, `max_queued_per_device`, the one-time prekey pool and receipts are replaced by the ones above.

---

## 18. Known leaks and accepted risks

The register in v1 §17 still applies, apart from what this document changes. New or changed entries:

| Leak or risk | Status |
|---|---|
| The server sees source addresses. A client that holds a signed socket and sends anonymous messages from the same address can be linked to them by a server that wants to. | Not solved by sealed sender, in v1 either. Needs a relay or mix network. |
| Groups of anonymous messages sent close together show who belongs together: own-device copies, token rotation, `ident`, receipts after unlocking. | Delay, spreading and separate requests blur this and do not remove it. |
| The server sees attachment size (Padmé), time of upload and download, and addresses. It can connect an upload with the message that follows it. | Accepted. |
| The server sees whether an envelope is quiet, whether it used the intro or the contact token, and session setup by size. | Accepted: the alternatives are false notifications and no spam control. |
| Looking up an unknown sender's identity right after receiving their first message tells the server who they are. A stranger can trigger such lookups for accounts of their choice. | Limited in number. The address problem gives this away already. |
| A VAPID key tells the push provider which server an endpoint belongs to. | Accepted. |
| First messages before the reply are authenticated by X25519 only. | Matters only against an attacker who has a quantum computer at that moment. §5.5 keeps it from replacing a confirmed session. |
| Whoever has the recovery code or the unlocked primary has the identity. Without the code a lost primary cannot be replaced. | §3.5, §3.6. |
| After a reset, a server that cooperates with the thief can still present the old key to people who never had contact with the user. | The safety number shows it. |
| Forged envelopes that name a contact can lead to a recovery hours later, and can use up `recovery_per_day`. | Delay and the limit hide the cause, not completely. Starts that the user's own message triggers are not limited by it. |
| Someone who can forge first messages sees from an `ack` that the named account is an accepted contact. | Needs a quantum computer or stolen keys. Delayed and limited per day. |
| A contact with a modified client gets up to `acks_per_day` invisible answers a day and learns when the phone was unlocked. | Accepted; visible texts show more. |
| The signed statement about a deleted account (§3.7) goes to anybody who asks with its `user_id`, since the server has no key left to check a signature. It shows that the account existed, when it was deleted, and its keys. | Counted as a lookup. |
| A server that was set back to a backup brings back acknowledged messages and, **if its journal is lost as well**, removed devices, replaced account keys and deleted accounts. | Clients drop the messages by id. Devices repair the rest as far as they can (§14.2). |
| On a server that went back without its journal, a device that was the primary of an earlier list under the same key, such as a stolen phone that was replaced, can send that list again and receive new messages until the owner's device sends the current one. | The newer list wins, and contacts who saw the removal refuse the old one. After a server went back, a suspected former primary is removed with a restore or a reset. |
| The journal holds signed lists, records and token hashes for 90 days, of deleted accounts too. | Nothing in it is secret except the intro token, which everybody can ask for. |
| A copy of the client's store that is less than an hour old can repeat message keys (§14.2). | The sealed layer hides it from server and network. |
| A server can withhold lists, manifests and messages, and can give someone **not yet contacted** a wrong account for a username. | `dl` and `pl` show withheld or split lists. They do not show a hidden **reset**; only comparing the safety number does. |
| A contact can use a quarter of a recipient's rates per source address, and with time or many addresses fill the queue. The recipient cannot tell who did it, since the sender is hidden. | Accepted. Rotating the contact token with "stop now" ends it. |
| One one-time prekey is shared within a day. | As in v1: bounds draining at the cost of some forward secrecy for first messages. |
| The protocol has had no outside review. The combination in §5 and §6 is new as a whole, though made of known parts. | **External review before public use.** |

---

## 19. Reserved

Groups (`session_type` 0x01, `group_id`, `group.*`); voice messages (`voice` pointer); calls (`call.*` over the pairwise session); typing indicators; profile name and picture; disappearing messages; rotation of the sealing key; key transparency for `AIK`; anonymous tokens for first contact; cover traffic (`docs/COVER_TRAFFIC.md`); encrypted backup.
