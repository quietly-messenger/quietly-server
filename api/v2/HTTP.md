# Protocol v2: JSON shapes of the HTTP interface

[`PROTOCOL.md`](PROTOCOL.md) says what the calls mean and who may make them. This file says how their bodies look, as the server implements them, and settles details that the specification leaves open. Where the two disagree, `PROTOCOL.md` is right and the server has a bug.

## Conventions

- Binary values are base64url without padding, decoded strictly: one value has one spelling. `b64(n)` below means n bytes.
- Every JSON request body has `"v": "quietly/2"`; anything else is `version_mismatch`. Every answer with a body has it too.
- Writes without a result answer `204` with an empty body. All answers are `Cache-Control: no-store`.
- An error is `{ "v", "code", "message" }`. Branch on `code`. `rate_limited` comes with `Retry-After` in seconds.
- User ids are lower-case UUIDs. Device ids are numbers. Times are Unix milliseconds.
- **HOST** of a request signature is what the server knows from its `SERVER_HOSTS` setting: lower case, with the port unless it is 443, for example `localhost:8080`. The host name in a device list has the same form and stays the same for the life of the account.
- The path that is signed includes the query string, exactly as it is sent.

Headers of a signed request:

```
X-Quietly-Version:   quietly/2
X-Quietly-Device:    <user_id>.<device_id>
X-Quietly-Timestamp: <unix ms>
X-Quietly-Nonce:     <b64(16)>
X-Quietly-Signature: <b64(3373)>
```

Two codes cover more than one case:

| Code | HTTP | When |
|---|---|---|
| `conflict` | 409 | a token version or manifest id that does not follow the stored one; an account with this key exists or existed; an attachment part after completion, or completion while parts are missing; a link field that was written already or comes too early; a push activation value that does not fit |
| `not_found` | 404 | no such path, or not with this method; an attachment that is unknown, expired, unfinished (for a download) or called with a wrong write key |

## Shared parts

```
signed list      "list": b64, "list_sig": b64(3373)
signed manifest  "manifest": b64, "manifest_sig": b64(3373), "one_time_prekeys": [ { "id": 101, "key": b64(1600) }, … ]
```

`one_time_prekeys` holds exactly the keys that the manifest names.

## Server

### `GET /v2/server`

```json
{ "v": "quietly/2", "suites": [513], "registration": "open",
  "pow": { "challenge": "b64(56)", "bits": 20, "window_ms": 300000 },
  "limits": { "max_devices_per_account": 5, "token_overlap_days": 7, "message_ttl_days": 30, "intro_pow_bits": 18,
              "att_max_bytes": 104857600, "att_part_bytes": 524288, "att_ttl_days": 45 },
  "vapid_key": "b64(65)",
  "server_time": 1798800000000 }
```

`registration` is `open`, `invite` or `closed`.

Each call gives a new challenge. It is for one registration attempt: once the server has checked the proof, it is spent, and a second try gets `pow_stale`.

## Accounts

### `POST /v2/accounts`

Signed with the key in `record`.

```json
{ "v": "quietly/2", "username": "alice",
  "pow": { "challenge": "b64(56)", "nonce": 4711 }, "invite": "b64(16)",
  "aik": "b64(1984)", "record": "b64(3229)",
  "list": "…", "list_sig": "…",
  "manifest": "…", "manifest_sig": "…", "one_time_prekeys": [ … ],
  "intro_token": "b64(32)", "contact_token": { "hash": "b64(32)", "ver": 1 } }
```

`201`: `{ "v", "user_id", "device_id": 1, "username" }`. Errors: `username_invalid`, `username_taken`, `registration_closed`, `invite_invalid`, `pow_invalid`, `pow_stale`, `signature_invalid`, `invalid_payload`, `conflict`.

`invite` is the 16 bytes of the code, not its text. It is needed only if `registration` is `invite`, and otherwise neither checked nor used up. `invite_invalid` is the one answer for a code that is missing, unknown, expired, revoked or used up. The proof of work is spent then, so fetch a new challenge for the next try. `username_taken` does not use up the invite.

`pow.nonce` is a JSON number. Both tokens start at version 1.

### `GET /v2/users/{username}` and `GET /v2/identity/{user_id}`

```json
{ "v": "quietly/2", "user_id": "…", "username": "alice", "aik": "b64(1984)",
  "resets": [ { "statement": "b64(4018)", "sig": "b64(3373)" } ],
  "list": "…", "list_sig": "…", "records": [ "b64(3229)" ], "intro_token": "b64(32)" }
```

`resets` is in the order in which they happened and may be empty. Unknown and deleted accounts are both `user_not_found`.

### `GET /v2/identity/{user_id}/devices/{device_id}/bundle`

```json
{ "v": "quietly/2", "user_id": "…", "device_id": 1, "suite": 513,
  "manifest": "…", "manifest_sig": "…", "one_time_prekey": { "id": 101, "key": "b64(1600)" } }
```

`one_time_prekey` is `null` when none is left. Errors: `device_unknown`, `device_not_ready`.

### `PUT /v2/device-list`

Signed by the primary. `records` holds one record for each device that is new in the list, and nothing else.

```json
{ "v": "quietly/2", "list": "…", "list_sig": "…", "records": [ "b64(3229)" ] }
```

Errors: `forbidden` (not the primary), `list_conflict`, `device_limit_reached`, `suite_unsupported`, `signature_invalid`, `invalid_payload`. The primary device cannot hand over its role here; that is what a restore is for. The version may be any number above the stored one. Here and in a registration, restore and reset, `timestamp_out_of_window` means that `issued_at` of the list is more than 5 minutes ahead of the server's clock. `rate_limited` after 100 lists of one device or 300 lists and restores under one account key in a day.

### `PUT /v2/devices/self/prekeys`

`{ "v", "manifest", "manifest_sig", "one_time_prekeys" }`. `conflict` if the manifest id does not grow. A repeat of the stored manifest succeeds and does not bring used keys back.

### `PUT /v2/account/intro-token`, `PUT /v2/account/contact-token`

```json
{ "v": "quietly/2", "token": "b64(32)", "ver": 2 }
{ "v": "quietly/2", "hash": "b64(32)", "ver": 2, "stop_previous": false }
```

Both tokens have versions, and the same rule holds for both: higher than the stored one by at most 1000, or a repeat of what is stored. Normally it is one higher. It may jump so that an account goes on after the operator had to restore a backup (§14.2). `stop_previous` is "stop now" of §11.1: it ends the overlap of all earlier contact tokens. It may also be set on a repeat of the current version. A replaced intro token stops working at once. A device can change each of them 100 times a day; more gets `rate_limited`.

### `GET /v2/account/state?start=N`

```json
{ "v": "quietly/2", "username": "alice", "aik_fp": "b64(32)",
  "device_list_version": 1, "device_list_hash": "b64(32)",
  "intro_token_ver": 1, "intro_token_hash": "b64(32)",
  "contact_token_ver": 1, "contact_token_hash": "b64(32)",
  "manifest_id": 1, "start_counter": 6, "push_active": true }
```

With the versions and hashes a device notices that the server went back to an older state, and sends again what it lacks (§14.2). `aik_fp` is the one of §3.4. `device_list_hash` is `H(list)`, as `dl` in a message has it. The two token hashes are SHA-256 of the token; for the contact token that is what was uploaded. `manifest_id` is the one of the device that asks, and 0 if the server has none of it.

`start` is the start counter of §14.2 and may be left out. `start_counter` in the answer is the highest value stored **before** this request. Raise the counter before every attempt and not only once per start: after a lost answer, the same value would look like a restored copy.

`push_active` says whether the server uses the push endpoint of this device. It forgets endpoints that the provider does not know any more, and then the app has to register again.

### `POST /v2/account/restore`

`{ "v", "list", "list_sig" }` from a linked device. A fresh installation adds `record`, `manifest`, `manifest_sig` and `one_time_prekeys`, and signs with the key in `record`.

The device that signs the request has to be the primary of the list. Repeating the same bytes succeeds. Errors: `list_conflict` (the account has another key or a newer list by now), `signature_invalid`, `invalid_payload`, `device_limit_reached`, `rate_limited` after 100 restores in a day.

**Repairing an account after the server went back** to an older state (§14.2) is the same call with the current list, unchanged, and what the server lacks:

```json
{ "v": "quietly/2", "list": "…", "list_sig": "…", "records": [ "b64(3229)", … ],
  "resets": [ { "statement": "b64(4018)", "sig": "b64(3373)" }, … ],
  "intro_token": { "token": "b64(32)", "ver": 101 },
  "contact_token": { "hash": "b64(32)", "ver": 102 } }
```

- `resets` are the statements that the server lacks, in order; the first one is signed by the account key that the server has. With them, `records` has the record of **every** device in the list, and both tokens are required and taken as they are. All devices of the old key go, and no version or device id is compared. `list_conflict` means that `resets` does not start at the key of the server: fetch the identity again.
- Without `resets`, if the server has the same key and only another primary, `records` needs the devices that the server does not know. Others may come along. Tokens are ignored; send them with the calls above if the server has older ones.
- `record` with a manifest is for a fresh installation. Here all records go into `records`, and every device then uploads a new manifest; until then it is `device_not_ready`.
- A request has at most 256 KiB, which is room for about 20 statements.

### `POST /v2/account/reset`

Signed with the key in `record`, the record of the one new device.

```json
{ "v": "quietly/2", "reset": { "statement": "b64(4018)", "sig": "b64(3373)" },
  "list": "…", "list_sig": "…", "record": "b64(3229)",
  "manifest": "…", "manifest_sig": "…", "one_time_prekeys": [ … ],
  "intro_token": "b64(32)", "contact_token": { "hash": "b64(32)" } }
```

`200`: `{ "v", "intro_token_ver": 101, "contact_token_ver": 102 }`. The new key is inside the statement. The server gives the new tokens versions that are 100 higher than the stored ones (or begins at 1 if those were above 2^31), because a fresh installation may not know the old ones. Earlier contact tokens stop working at once, without overlap. The wake token and the push endpoint went with the old devices. Repeating the same bytes succeeds.

Version and device ids in the list are not compared with the stored ones. The one device of the list signs the request.

Errors: `list_conflict` (the account has another key by now), `signature_invalid`, `invalid_payload` (also for a key that the account had before), `forbidden` after 256 resets, `rate_limited` after 10 resets and repairs in a day, `suite_unsupported`.

### `DELETE /v2/account`

`{ "v", "timestamp": ms, "sig": b64(3373) }`, where `sig` signs user id and timestamp with the account key. The timestamp may be five minutes off. Afterwards the account's devices get `device_revoked` with `"account_deleted": { "timestamp", "sig", "resets": [ { "statement", "sig" } ] }` in the error. They can check the statement with the key that the resets lead to from the one they have pinned (§3.7).

## Messages

### `POST /v2/messages`

Not signed. Headers `X-Quietly-Version` and `X-Quietly-Delivery-Token: <b64(32)>`, the token itself and not its hash.

```json
{ "v": "quietly/2", "recipient": { "user_id": "…", "device_id": 1 }, "sealed": "b64", "quiet": false,
  "pow": { "ts": 1798800000000, "nonce": 4711 } }
```

`quiet` is required. `pow` is needed with the intro token and ignored with the contact token. `202`: `{ "v", "id", "server_ts" }`.

| Error | Meaning |
|---|---|
| `delivery_rejected` | everything that is wrong on the recipient's side, always the same |
| `pow_invalid`, `pow_stale` | intro token without a valid proof |
| `payload_too_large` | above 64 KiB, or above 16 KiB with the intro token |
| `invalid_payload` | not one of the padded sizes |
| `rate_limited` with `Retry-After` | too many messages for this recipient, try later |
| `queue_full` (429) | the queue for contacts of this device is full. A full queue for strangers gives the same `202` as a stored message, and only the gap marker of the recipient counts it |

### `GET /v2/messages?limit=100`

```json
{ "v": "quietly/2", "remaining": 0,
  "messages": [ { "v": "quietly/2", "id": "26 characters", "recipient": { "user_id": "…", "device_id": 1 },
                  "tier": "contact", "quiet": false, "sealed": "…", "server_ts": 0, "ttl_expires_at": 0 } ],
  "gap": { "id": 3, "contact": 2, "intro": 1, "since": 0, "until": 0 } }
```

Messages come in order of arrival and come again until they are acknowledged, so acknowledge before fetching on. One answer holds at most `limit` messages (500 at most) and about 4 MiB of content. The client has about 30 seconds plus one for every 16 KiB to read it, so on a slow connection ask for fewer. `remaining` counts everything that waits and is not in this answer. `gap` is there only if messages were refused because the queue was full.

### `POST /v2/messages/ack`

`{ "v", "ids": [ … up to 100 … ], "gap": 3 }`. Both are optional. `gap` confirms the marker with that id; if more messages were refused since, it stays. Unknown ids are ignored.

### `GET /v2/ws`

Signed like any `GET`. JSON text frames:

| From | Frame |
|---|---|
| server | `{ "type": "message", "v", "envelope": { … } }` for each new message while connected |
| server | `{ "type": "account", "v", "device_list_version": 4 }` after the account got a new device list |
| server | `{ "type": "error", "v", "code", "message" }`, `{ "type": "pong", "v" }` |
| client | `{ "type": "ack", "ids": [ … ], "gap": 3 }`, `{ "type": "ping" }` |

Nothing is pushed on connecting: connect first, then fetch the queue. The server pings every 30 seconds and closes a connection that is silent for 90. A device has one connection; a new one replaces the old. A connection that cannot keep up is closed.

## Waking a locked phone

### `PUT /v2/devices/self/wake`

`{ "v", "hash": "b64(32)" }`, the SHA-256 of a wake token of 32 random bytes. `null` or no `hash` removes the token. Replacing or removing it closes the wake socket.

### `GET /v2/wake`

WebSocket with the header `X-Quietly-Wake-Token: <b64(32)>`, the token itself. `forbidden` if it is unknown. The only frame is the text `{"type":"wake"}`. The server pings every 4 minutes and closes a connection that is silent for 15; answer its pings, which WebSocket libraries do by themselves, and send nothing else.

A wake comes for the first message that is not quiet, then after 15 minutes, 1 hour and 6 hours as long as such a message waits. The next cycle begins with the first message after all of them were **acknowledged**. If only some were, it begins 30 seconds after that ack, so acknowledge everything that `remaining` announces. After the last reminder it also begins when another message arrives, or when the wake socket is opened and messages from contacts still wait. For messages with the intro token there is at most one wake per hour; one that arrives earlier waits for the end of the hour. The server pings right after a wake; if no pong comes, it repeats the wake when the socket is opened again. So a wake may come twice and is never lost with a dead connection. A device that is connected to `/v2/ws` is woken only if it does not acknowledge a message within 30 seconds.

### `PUT /v2/devices/self/push`

```json
{ "v": "quietly/2", "endpoint": "https://…", "p256dh": "b64(65)", "auth": "b64(16)" }
```

`200`: `{ "v", "active": false }`. Register with the distributor using `vapid_key` from `GET /v2/server`. The server sends `{"type":"activate","value":"b64(32)"}` to the endpoint. Repeat the request with `"activation": "<that value>"` in addition, and the answer is `"active": true`. From then on the endpoint gets `{"type":"wake"}` and no wake socket is needed. Repeating the request without `activation` sends a new value as long as the subscription is not active; ten times per hour at most.

`"endpoint": null` removes the subscription. `conflict`: this is not the value that was sent last, or it belongs to another subscription.

## Linking a device

The id of the mailbox is in the header `X-Quietly-Link: <b64(16)>`. Nothing is signed.

| Call | |
|---|---|
| `PUT /v2/link/{field}` | `offer`, `hello`, `reveal`, `grant`, in this order. The body is the raw bytes. `204`, also for a repeat of the same bytes; `conflict` for other bytes or a field that is too early |
| `GET /v2/link/{field}` | the raw bytes, or `not_found` as long as the field is not there. Ask again every two seconds |
| `DELETE /v2/link` | `204`, always |

The offer opens the mailbox, and five minutes later it is gone. `offer`, `hello` and `reveal` have at most 16 KiB each, `grant` 256 KiB. One address can open 20 mailboxes per hour. A restart of the server loses open mailboxes; start again with a new code.

## Attachments

None of these calls is signed. The object is named by the header `X-Quietly-Object: <b64(32)>`, and the uploader proves itself with `X-Quietly-Write-Key: <b64(32)>`.

### `POST /v2/attachments`

Header `X-Quietly-Delivery-Token` with the recipient's **contact** token.

```json
{ "v": "quietly/2", "recipient": "<user_id>", "size": 49168, "write_hash": "b64(32)" }
```

`size` is the length of the encrypted object, `write_hash` the SHA-256 of the write key. `201`:

```json
{ "v": "quietly/2", "id": "b64(32)", "parts": 1, "part_bytes": 524288, "expires_at": 1802688000000 }
```

| Error | Meaning |
|---|---|
| `delivery_rejected` | the recipient does not exist or the token is not its contact token |
| `payload_too_large`, `invalid_payload` | more than `att_max_bytes`; not a length that padding produces |
| `rate_limited` | a quota of the recipient or of this address is used up |
| `storage_full` (507) | the server has no room; try another day |

If the answer is lost, start again with a new object; the lost one disappears after a day.

### `PUT /v2/attachments/parts/{n}`

The body is the raw part. Parts are numbered from 0. Every part has `part_bytes` bytes except the last, which has the rest. `204`. Repeat a part as often as necessary, also several parts at a time; after completion the answer is `conflict`. Each try counts against the quotas by its full length. A part has to arrive within two minutes.

### `GET /v2/attachments/parts`

`{ "v", "size", "parts": 4, "have": [0, 2], "complete": false }`

### `POST /v2/attachments/complete`

No body. `204`, also when repeated; `conflict` if parts are missing.

### `GET /v2/attachments`

Only `X-Quietly-Object`. The whole object, or with `Range` a piece of it (`206`).

### `DELETE /v2/attachments`

`204`, also if the object is already gone.
