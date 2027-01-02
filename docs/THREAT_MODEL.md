# Threat model

This is the deployment half of the metadata register in `api/v1/PROTOCOL.md`
§17. The protocol section states what the home server can observe; this
document names the adversaries, what each of them can and cannot do, and what
an operator must configure for the promises to hold.

## Assets

| Asset | Where it lives | Protected by |
|---|---|---|
| Message plaintext | client devices only | X3DH + Double Ratchet (§8–9), sealed sender (§10) |
| Identity private keys | client devices | never sent to the server; server holds public halves only |
| Ratchet / session state | client devices | client key store (SQLCipher or Keystore equivalent — client-side work, not yet implemented) |
| Queued message content | server DB, as ciphertext | E2EE; a server or DB compromise yields ciphertext and metadata, not plaintext |
| Delivery tokens | server DB, **plaintext** | nothing at rest (§6); compromise ⇒ spam rights for every device, recovered by rotation |
| History of account changes (user ids, usernames, device lists, keys, tokens, when each changed), deleted accounts included | journal file outside the DB, **plaintext**, 90 days by default | file permissions; lists, resets and deletions are signed, tokens are not, so whoever can write the file can replace delivery tokens when it is applied, but not take over an account |
| Metadata (who↔whom, timing, sizes, IPs) | server DB + logs + operator infrastructure | minimized, **not** hidden (§17) |

## Adversaries

### 1. Passive network observer

Sees TLS metadata: which client connects to which server, when, and how much
traffic flows. Cannot read content (TLS + E2EE). A *global* passive adversary
who watches both ends can correlate conversations — §17 documents this as
accepted. Size padding (§16.1) and delivery jitter (§15) are partial
mitigations; cover traffic remains a reserved gap.

### 2. Malicious or compromised home server

Can read the full §17 register (per-message recipient, quantized size, and
timing; presence; IPs; and the source address/timing of first-contact fetches
— but not *which* device made them, §12.6–12.8), deny or delay service, drop
messages, and serve stale prekey bundles — substitution is eventually detected
by TOFU pinning and safety numbers (§2.0.1, §9.5), not by the crypto itself.
Cannot read content, forge a sender (inner ratchet + sealed sender), or learn
anything from a push wakeup.

### 3. Database compromise (dump, no process access)

Yields queued ciphertext, metadata, public keys, and **plaintext delivery
tokens**. Tokens allow spamming devices until they rotate (§6); they do not
decrypt anything. Session keys, ratchet state, and private identity keys never
exist on the server. The trust service's admin token is configuration, not
database state — keep it out of DB backups.

### 4. Malicious push provider

Sees that a wakeup was sent and the endpoint URL the device registered —
content-free by construction (`{"type":"wake"}`). Can suppress or delay
wakeups (availability), cannot read messages or learn senders. The endpoint
URL itself is device-chosen metadata the provider learns; register opaque,
rotatable topics (§12.12).

### 5. Malicious federated peer / CA

The federation trust anchor is the CA; compromising it can authorize bogus
peers, but cannot read content or impersonate a sender (the inner ratchet
authenticates, §10.4). Peers can only inject ciphertext that fails to decrypt.
Gateways verify certificates, live revocation (polled every 30 s, fail-closed
at boot), the ±5-minute timestamp window, and nonce replay
(`docs/FEDERATION.md`).

### 6. Compromised client device

The Double Ratchet heals *future* messages after a ratchet step (post-
compromise security), but everything stored on the device is exposed. Local
database encryption and key management are the client's responsibility and are
not yet implemented.

### 7. Abuser: bulk registration and anonymous submission

Account creation is gated by a stateless proof of work and per-IP throttling.
PoW is a speed bump, not a gate (§4.3): solves are bankable within the window.
Submission requires a recipient's delivery token (§6), so an anonymous sender
can only spam recipients whose tokens leaked or were fetched. Public
registration is gated on the checklist below.

### 8. The operator (self-hosting reality)

The operator controls the server, its logs, and its legal exposure. Quietly is
self-hosted, so the honest framing is "trust your (or your admin's) server
with metadata, never with content". Deployment reality is part of the model:
reverse proxies, load balancers, and container platforms log source IPs and
request times unless deliberately configured not to (§17).

## Deployment checklist

- [ ] TLS terminated — in-process (`TLS_CERT_FILE`/`TLS_KEY_FILE`, TLS 1.3) or
      by a terminator you control.
- [ ] `TRUST_ADMIN_TOKEN` set (the trust service refuses to start without it);
      no default credentials anywhere.
- [ ] PostgreSQL not exposed publicly; `sslmode=require` or stronger off-host.
- [ ] Proxy/platform access logs configured deliberately (retention, IP
      logging).
- [ ] Behind a reverse proxy: `TRUSTED_PROXIES` lists exactly those proxies, so
      `X-Forwarded-For` is honored only from them (without it the header is
      ignored and every request keys on the proxy's own address).
- [ ] Per-IP throttling (`REQUESTS_PER_MINUTE`) and the per-address bundle-fetch
      limiter (`BUNDLE_FETCH_PER_HOUR`) verified under load; the first-contact
      endpoints (§12.6–12.8) are unauthenticated and must stay behind them.
- [ ] Federation gateway reachable only as intended, with its per-peer delivery
      budget (`S2S_REQUESTS_PER_MINUTE`) sized for real peer traffic.
- [ ] `POW_DIFFICULTY` raised above the default, plus screening a proof of
      work cannot provide (CAPTCHA, invite gate), before opening registration.
- [ ] Backups treated like the database they copy (ciphertext + delivery
      tokens + metadata).
- [ ] `trust` internal-only; `gateway` behind TLS or bound to localhost until
      real peers exist.
- [ ] Federation requires `TRUST_URL` reachable at boot (the gateway fails
      closed otherwise) — monitor that dependency.

## Out of scope for v1 (not claimed)

Cover traffic; timing obfuscation beyond `delivery_jitter_ms` (which exists,
default 0); protection against a global passive adversary; quantum resistance;
formal verification; external audit (**required before public beta**, §17.1).
Size padding is implemented and specified in §16.1 — it removes the length
signal for compliant clients, and it is not server-enforced. When media,
calls, and backups land they each need a threat-model update — a TURN relay
sees IP pairs and traffic shape, media blobs leak sizes, and backup recovery
phrases become a new key-management surface.

## Gates before public registration

1. External review of the crypto core and protocol (§17.1).
2. Independent fuzzing and second known-answer vectors for X3DH, the ratchet,
   and the wire formats.
3. Registration abuse controls: raised difficulty, per-IP limits, and a
   CAPTCHA or invite gate.
4. Client key store (SQLCipher/Keystore) implemented and reviewed.

---

# Threat model for protocol v2 (not implemented yet)

Applies once [`api/v2/PROTOCOL.md`](../api/v2/PROTOCOL.md) is implemented. Until then the sections above describe the running system. Only differences are listed.

## Assets that are new or move

| Asset | Where it lives | Protected by |
|---|---|---|
| Account identity key | the primary device and a recovery code on paper | the client's encrypted database (`docs/v2/CLIENT_SECURITY.md`); where the owner keeps the paper |
| Message store, search index, sessions | client devices | database key wrapped by PIN and phone hardware, or by a passphrase on desktop |
| Photos and files | server disk and client disk, encrypted | a random key per object, sent inside the message |
| Contact token | the user's contacts; the server has a hash | rotation when someone is blocked |
| Invite codes | operator and invited person; the server has a hash | 128 bits, expiry, limited uses |

## Adversaries

### 9. Recorder with a future quantum computer

Stores traffic or server blobs now and decrypts later. **Content:** has to break ML-KEM-1024 and X25519 of the handshake. **Sender of a message:** ML-KEM-768 and X25519 of sealed sender. **Recipient, timing, sizes, tokens, signed requests:** hidden from a network recorder only by TLS, so the server has to offer `X25519MLKEM768`; if the client's TLS library does not support it, that metadata is readable later.

### 10. Active attacker with a quantum computer

Can forge an X25519-authenticated first message in someone's name. Cannot read the reply, cannot continue the session, and cannot forge device lists, prekeys or signed requests, which also need ML-DSA-65. Does not exist today.

### 11. Someone holding the phone

| Situation | Result |
|---|---|
| Locked, no root | 10 guesses with growing waits, then the data is gone (with the setting on) |
| Copy of the storage without the phone | useless: each guess needs a key inside the phone |
| Root on the locked phone | **assume that all 6-digit PINs can be tried within hours.** Only a phone that enforces single-use keys in hardware keeps the limit of 10, and this is not tested yet. A long PIN or passphrase helps in any case |
| Root and the user's finger, biometrics on | open |
| App unlocked, or left a few minutes ago | everything visible in the app; the key is in memory until the app locks |
| Wake token stolen | learns when something is waiting, nothing else |

### 12. Someone forcing the user to unlock

The duress PIN erases the local profile and all data and shows the welcome screen of a fresh installation. Someone standing next to the user can guess what happened; the data is gone by then. Other linked devices keep everything, a forensic examiner can see that something was erased. A fingerprint can be taken by force, so it is off by default.

### 13. Someone with the computer or a copy of its disk

The passphrase is the only protection. The PIN protects a running, locked app from someone at the desk. Malware under the same user account can read everything while the app is unlocked and can write in the user's name. It does not get the account key, so removing the computer from the phone ends it. Contacts notice nothing.

### 14. Tricking the user into linking a device

Known from attacks on Signal users. A link code works only from the settings screen, after the PIN, never from a link or the system camera, both screens show digits to compare, and every device shows a notice that stays. A user who follows all steps for an attacker is not protected. The intruder then reads and writes messages and sees the contact list until removed, and cannot take the account over, since that needs the account key.

### 15. Malicious contact or stranger

Strangers: text only, small separate allowance, no receipts, no automatic downloads. Contacts: can send harmful images, and can learn when the user is active from delivery receipts; both are reduced, not removed. A contact can also use up the recipient's shared allowance from many addresses, and the recipient cannot see who it was. Blocking rotates the contact token.

### 2 again. Malicious home server

Can no longer add a device to an account, replace prekeys without being noticed, pass off its own ML-KEM key as a victim's, or make clients erase themselves. Can still hold messages and lists back, show different lists to different people until a message reveals it, connect addresses and groups of messages sent together, connect uploads with messages, and give a wrong account for a username the user has **not** contacted before. Comparing the safety number remains the answer to the last one.

### 7 again. Registration abuse

`invite` is the default. Codes cannot be guessed, all failures look the same, and the switch takes effect at once. `closed` is the emergency setting. None of it limits messages arriving from other servers.

## Additions to the deployment checklist

- [ ] TLS terminator offers `X25519MLKEM768` (nginx with OpenSSL 3.5 or later).
- [ ] Attachment directory on its own volume with a size limit; not in database backups.
- [ ] Request headers are not logged: object ids, link ids and tokens travel there.
- [ ] The proxy allows long silence on `/v2/wake` (`proxy_read_timeout` above 15 minutes; the checked-in configuration has 120 seconds).
- [ ] Registration mode checked: `quietly-server admin registration show`.
- [ ] Request bodies are not logged anywhere.

## Still out of scope

Hiding who talks to whom from a server that records source addresses; a global network observer; malware on an unlocked device; formal verification. An outside review is still required before public use.
