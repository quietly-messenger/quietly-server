# Protocol v2: implementation plan

The specification and the screen mockups were approved on 1 January 2027. Each piece is one pull request. A piece can start when everything in its "Needs" column is merged; pieces in the same wave do not need each other.

## Pieces

**quietly-crypto**

| Id | Piece | Needs |
|---|---|---|
| C1 | Go 1.27. Composite signature, hybrid key types, labels. Test vectors: NIST ACVP for ML-KEM and ML-DSA, IETF vectors for the composite. | |
| C2 | Account key and recovery code, device record, signed list, manifest, safety number, request signature | C1 |
| C3 | Handshake, accept message, ratchet, session choice and recovery, sealed sender, padding, session export. Known-answer vectors, randomised schedules, fuzzing. | C2 |
| C4 | Attachment encryption and Padmé, streaming | |
| C5 | C interface for C2–C4, Android build on Go 1.27, size check | C3, C4 |
| C6 | Link offer, grant and comparison digits, with their C interface | C5 |

**quietly-server**

| Id | Piece | Needs |
|---|---|---|
| S1 | New schema and `/v2` accounts, lists, identity, bundles, request authentication, server-issued proof of work, restore by code, start counter. v1 routes only behind a test flag that refuses to start on a public address. Registration switch `open` / `closed` with the admin command. | C2 |
| S2 | Message submission and fetch, two tokens, separate queues and limits, first-contact proof of work, quiet flag, batched ack | S1 |
| S3 | Attachment storage in parts, quotas, clean-up; volume and container user in Compose | S2 |
| S4 | Wake token, wake socket, Web Push with VAPID; nginx location with a long timeout | S2 |
| S5 | Link mailbox, identity reset | S1 |
| S6 | Mode `invite` and invites, as the new default | S1 |
| S7 | Operator checklist, remove v1 code and tables | S2 |
| S8 | Federation on v2 certificates and requests | S2 |

**quietly-client**

| Id | Piece | Needs |
|---|---|---|
| K0 | **Tests on a real phone:** single-use Keystore keys, alarm-based locking, wake socket and battery. Desktop: screen-lock events. Short report, no product code. | |
| K1 | Library test, encrypted database, search, transactions with `synchronous = FULL`. First with v1 messages. | |
| K2 | Lock file, PIN, passphrase on desktop, auto-lock, biometrics, duress erase with clean-up at start | K0, K1 |
| K3 | Address rule out of shared code, debug build with local HTTP, `adb reverse` script, CI check of release builds | |
| K4 | Move to protocol v2: identity, pins, sessions, tokens, requests, blocking, identity-change warning, recovery code shown and entered | C5, S2, K1, K2 |
| K5 | Message types: replies, reactions, edits, deletion, receipts, outbox | K4 |
| K6 | Photos and files: re-encoding, upload, download, viewer | K5, S3 |
| K7 | Wake socket, UnifiedPush, notification | K0, K4, S4 |
| K8 | New screens from the approved mockups on a fake core | mockups |
| K9 | Linking, removal, copies to own devices, reset | K6, K11, S5, C6 |
| K10 | Registration screens for invites and closed mode | K4, S6 |
| K11 | Connect K8 to the real core | K6, K7, K8, K10 |

## Order

| Wave | In parallel |
|---|---|
| 0 | C1, C4, K0, K1, K3, K8 |
| 1 | C2, K2 |
| 2 | C3, S1 |
| 3 | C5, S2, S5, S6 |
| 4 | C6, K4, S3, S4 |
| 5 | K5, K7, K10 |
| 6 | K6, S7 |
| 7 | K11: **first version for two people: text, photos, search, PIN** |
| 8 | K9: second device |
| later | S8, groups, voice |

**Longest chain:** C1 → C2 → C3 → C5 → K4 → K5 → K6 → K11.

Registration control was asked for later. The on/off switch is small and belongs to S1, because the setting is useless if it comes after real accounts. Invites (S6, and their part of K10) can move to the end without blocking anything; until then the operator opens registration for a moment and closes it again.

The recovery code belongs to K4, because it cannot be added to an existing account key afterwards, and because "erase after 10 wrong PINs" needs a way back.

## Who touches what

- Byte layouts live only in `quietly-crypto`. The server and client never build them by hand.
- K1, K2 and K11 all touch client start-up, in that order. K8 stays in the app module.
- The erase of K2 deletes the app's whole data folder and not a list of files, so K6 and K7 do not have to change it. They add their files to its test.
- Migrations on the server are numbered when a piece is merged, not when it is started.

## Done means

- Every test from `quietly-crypto` passes on amd64 and arm64, with the same vectors read by a second implementation (a short Python script is enough).
- Integration test of two clients against a real server: first contact both ways at once; a first message that is sent 30 hours late; a device that was off for 40 days; 3000 messages in one chain; loss and reordering; forged first messages with the same, a higher and the highest generation; a message that only reached a session which lost the choice; a server set back to an old backup, twice and to different days, with a restore in between; a contact who is offline for a month; a clock that jumps; restart in the middle; power cut between commit and send; photo with an interrupted upload; block and token rotation; identity reset; restore with the new code after a reset, and refusal of the old one.
- A test server that lies: old lists, different lists for two users, `device_revoked` for everybody, no one-time prekeys. The client warns and never erases.
- On a phone: kill the app at each step of the duress erase and check that the next start finishes it; 10 wrong PINs; biometrics added; restart.
- A network capture shows only bucket sizes and no photo metadata.
- A separate audit after wave 7 by someone who did not write the code, as with v1. **An outside cryptographic review before public use.**
