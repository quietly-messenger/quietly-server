# Federation — first-cut design

> **Off at the moment.** This describes protocol v1. The gateway delivered into
> the v1 queues and was removed together with them; it is in the history of the
> repository. The trust service and `internal/federation` are still here as the
> starting point for the version on protocol v2
> ([`api/v2/PROTOCOL.md`](../api/v2/PROTOCOL.md) §16), and are not deployed.

`PROTOCOL.md` defers federation (§16 reserves only a `domain` field), so this is
a **provisional design**, not a normative spec. It will be frozen (and the S2S
domain strings moved into the shared `quietly-crypto/quietly` package) before
federation ships.

## Model

Every home server holds an Ed25519 identity key. A **Trust Service (CA)** issues
a certificate binding a server's domain to its public key, and publishes a
revocation list. Servers trust only certificates signed by the trust service.

| Component | Binary | Role |
|---|---|---|
| Trust Service | `cmd/trust` | Issues/revokes server certs; lists trusted servers |
| Federation Gateway | `cmd/gateway` | Receives signed S2S delivery requests, verifies, enqueues locally |

## Certificate

`ServerCert{ domain, public_key, not_after, signature }`, where `signature` is
the trust service's Ed25519 signature over
`domain || 0x00 || public_key || 0x00 || not_after` (`federation.SignCert` /
`VerifyCert`).

`not_after` is the expiry as Unix milliseconds and is **inside the signed
payload**, so it cannot be extended without the trust service's key. The trust
service issues certificates with a fixed validity (`TRUST_CERT_DAYS`, default
90 days); renewal is re-issuing the domain, which replaces the stored
certificate and clears its revocation flag. Gateways refuse certificates
past `not_after` (plus `MaxClockSkew` of grace for clock drift), and a zero or
missing expiry is malformed, not "valid forever" (audit F-03 residual).

## Delivery request

A gateway-to-gateway delivery carries the sender's certificate plus a signed
request:

```json
{
  "cert":   { "domain": "alice.example", "public_key": "...", "signature": "..." },
  "request": {
    "v": "quietly/1",
    "domain": "alice.example",
    "timestamp": 1785340800000,
    "nonce": "...",
    "recipient": { "user_id": "...", "device_id": 1 },
    "delivery_token": "...",
    "sealed": "...",
    "signature": "..."
  }
}
```

The request signature is the sender server's Ed25519 over

```
"quietly/1 s2s" || 0x00 || v || 0x00 || domain || 0x00 || timestamp || 0x00 || nonce
               || 0x00 || recipient.user_id || 0x00 || recipient.device_id
               || 0x00 || hex(SHA-256(delivery_token)) || 0x00 || hex(SHA-256(sealed))
```

(`SignedRequest.Sign` / `Verify`). Every field the receiver acts on is signed.
Earlier drafts left out `v` and `recipient`, so a delivery seen in transit —
or by the receiving server — could be re-addressed to another device, or
replayed against a different gateway (nonce caches are per gateway), under the
sender's valid signature. Text fields containing NUL are rejected so the
encoding stays unambiguous.

`delivery_token` is the recipient device's token (§6), fetched by the
originating client exactly as for a local submission.

A gateway accepts a delivery only when **all** of the following hold
(`federation.VerifyDelivery`):

0. the peer is within its request budget: `S2S_REQUESTS_PER_MINUTE` (default
   300) per source address per minute, enforced *before* any crypto so a flood
   spends bounded CPU. The limiter keys on the direct peer address and never
   trusts `X-Forwarded-For` (the F-23 class of bug must not reappear here;
   behind a TLS terminator all peers share one bucket, which still bounds
   total cost);
1. the certificate verifies against the trust-service public key and has not
   expired (`not_after`, with `MaxClockSkew` of grace);
2. the certificate's domain is not revoked **and its public key is the key the
   trust service currently certifies for that domain** (the gateway polls
   `GET /servers` every 30 s and **fails closed** at boot until the first
   successful poll). Matching the key, not only the domain, matters: re-issuing
   a domain after a key compromise must retire the old key, not re-validate
   it until its `not_after`;
3. the request's `domain` equals the certificate's `domain` and `v` is
   `quietly/1`;
4. `timestamp` is within ±5 minutes of local time (`federation.MaxClockSkew`);
5. the request signature verifies against the certificate's public key;
6. the `(domain, nonce)` pair has not been seen before within the window
   (in-memory replay cache; a gateway restart clears it, so the timestamp
   window is the backstop).

Only then are the sealed blob enqueued — after applying the same §12.13
envelope **and recipient** rules as local submission: empty blobs are rejected,
blobs larger than §15's `SEALED_BLOB_MAX` or messages with a lifetime other
than `MESSAGE_TTL_DAYS` are refused (audit F-25), and the recipient must be a
well-formed `user_id` naming an existing, unrevoked device whose delivery token
matches `delivery_token`, within the per-recipient meter and queue cap
(`delivery_rejected` / `rate_limited`, as in §12.13). Without the recipient
rules every certified peer was an unmetered relay into every local queue,
revoked devices included. Note the gateway's request-body
cap (256 KiB) is only a stream limit; the envelope limit is what bounds the
recipient's queue.

## Trust service operation

- Issuing (`POST /servers`) and revoking
  (`POST /servers/{domain}/revoke`) require
  `Authorization: Bearer $TRUST_ADMIN_TOKEN`. The service refuses to start
  without the token, so an exposed instance can never mint certificates
  anonymously.
- Issued certificates and revocations are persisted to `TRUST_STATE_PATH`
  (atomic write on every mutation) and reloaded at startup, so a restart cannot
  silently un-revoke a server.
- Certificates expire (`TRUST_CERT_DAYS`, default 90 days). Renew a server by
  re-issuing its domain: the new certificate replaces the old one and clears
  any revocation flag, so un-revoking also requires a deliberate re-issue.
- `GET /ca` and `GET /servers` are public (a directory is meant to be
  readable); they expose only public keys and revocation flags. `GET /servers`
  returns `servers` (domain → revoked) and `keys` (domain → the public key
  currently certified); a gateway refuses a certificate whose domain is absent
  from `keys`.
- `trust` and `gateway` must speak TLS 1.3 to peers (`TLS_CERT_FILE` /
  `TLS_KEY_FILE`, or a TLS terminator in front). The reference Compose file
  keeps `trust` internal and binds `gateway` to localhost until real peer TLS
  is configured.

## Not yet designed (explicit gaps)

- **User → home-server directory.** `user_id` is a globally-unique UUID, but
  there is no mapping from a federated `user_id` to its home server's domain.
  The trust service is a CA, not a directory; a directory (or domain-scoped
  usernames) is required before outbound routing works.
- **Outbound routing** on the sending side (which gateway to POST to).

Until these are resolved, federation is inbound-verification-only.
