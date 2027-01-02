# Protocol v2: why it looks like this

Companion to [`api/v2/PROTOCOL.md`](../../api/v2/PROTOCOL.md). Sources were read on 1 January 2027.

## 1. Short version

| Question | Answer |
|---|---|
| Is hybrid X25519 + ML-KEM right? | Yes. NIST allows it, BSI and ANSSI recommend it, and the EU certification rules of December 2026 require it for ML-KEM. |
| ML-KEM-768 everywhere? | No. **1024 in the handshake, 768 in the ratchet and sealed sender.** Apple's PQ3 makes the same split. |
| Hybrid signatures Ed25519 + ML-DSA-65? | Yes, in the IETF composite format, for the account key, device keys, prekeys and requests. Not for messages. |
| Signal's sparse ratchet? | No. Full ML-KEM in **every** ratchet step. Simpler, heals faster, and fits into padding that we send anyway. |
| New library? | No. Go 1.27 has ML-KEM and ML-DSA in the standard library. |

## 2. What the standards say

**Timelines.** NIST IR 8547 (final, October 2026) deprecates elliptic-curve key agreement and EdDSA after 2030 and disallows both after 2035. BSI stops recommending classical key agreement on its own after 2031, or after 2030 for very high protection needs, and classical signatures on their own after 2035. ANSSI recommends hybrids for both KEMs and signatures in products that must protect information after 2030.

**Parameter sets.** NIST recommends ML-KEM-768 as the default and describes 1024 as the highest category. CNSA 2.0, the US national-security profile, uses ML-KEM-1024 and ML-DSA-87 only. The European ECCG mechanisms, version 3.0 (December 2026), name ML-KEM-1024 and ML-KEM-768, advise the highest size that is feasible, and say that ML-KEM must be combined with a classical mechanism.

**Combining.** SP 800-227 (September 2025) allows combining secrets when at least one comes from an approved method, and warns that a plain `KDF(K1, K2)` does not preserve IND-CCA security. SP 800-56C is under revision to allow more freedom in the format. Our KDF input has the ML-KEM secret first, which fits the current text, and a hash of all keys and ciphertexts in the context, which answers the warning.

**Not a compliance claim.** X25519 and ChaCha20-Poly1305 are not NIST-approved algorithms. The design follows NIST's post-quantum guidance. It is not FIPS 140 or CNSA compliant, and does not try to be.

## 3. Decisions

### 3.1 ML-KEM-1024 in the handshake

Every later key depends on the handshake secret. Someone who recorded the whole conversation must break the handshake **and** each ratchet step. So 3.1 KB in the handshake, once per session, gives the whole recorded conversation the strongest parameter set, as a reserve against progress in breaking lattices. In the ratchet, 1024 would not fit a message into 4 KiB. Sealed sender stays at 768 for the same reason; it protects metadata, not content.

### 3.2 A full KEM in every ratchet step

Signal's SPQR splits an ML-KEM exchange into small pieces across many messages, with erasure coding and eleven states, because extra traffic matters at its scale. Its specification says that healing then takes more messages and is delayed by lost ones, and that plain KEM ratcheting is the simpler choice where bandwidth does not matter.

| | Full KEM per step (chosen) | SPQR |
|---|---|---|
| Extra bytes per message | about 2.3 KB | about 40 |
| Sealed blob for a short text | 4 KiB | 2 KiB or less, since sealed sender alone needs 1.1 KB |
| Healing after a compromise | one reply, as in the classical ratchet | dozens of messages with ML-KEM-768 and 32-byte pieces |
| State machine | the existing one | eleven more states |
| ML-KEM implementation | Go standard library | needs split encapsulation, which the standard library does not offer |

200 messages a day cost about 1 MB per recipient device, comparable to one or two photos. Writing our own split ML-KEM would break the rule "protocols, not primitives".

A throwaway Go model of §5 and §6 of the protocol was run with 60 random schedules of sending, reordering, replays and forgeries. All messages decrypted, every replay and forgery failed without changing state, and the sizes in the specification match. The rules for choosing between sessions, recovery and sending again (§5.5 to §5.7) were broken twice after they were first written, each time by a model made by somebody else. The current ones are checked with the model in `quietly-crypto` (`session/model_test.go`), which an auditor wrote from the text: two clients with held content, limits for answers, receipts, days offline, damaged sessions, restored stores, and attackers that forge first messages or send garbage without end. In 31 500 random runs of it, with the receipts of §9.3 and the limits that the next reviewer asked for added, nothing was lost except what the network lost inside a working session, and both sides always ended in one confirmed session. Repeating a message that has no receipt while a later one has (§5.7) cut those losses from 3984 to 1 in 7500 runs. Switching off the rules for own starts, `held_max`, repeated answers or the restarted row makes at least one scenario fail. A full round trip with two ratchet steps took 1.5 ms, an ML-DSA-65 signature 1 ms and a verification 0.3 ms on a 2.8 GHz server core. The model is not in the repository and is no substitute for the tests in the plan.

### 3.3 Post-quantum authentication without signing conversations

Signal states that PQXDH does not authenticate against an active quantum attacker. Apple signs messages classically. Both argue that authentication cannot be attacked afterwards from a recording, so it can wait. That is right, but keys that people compare in person and pin for years should not wait. In v2 the account key is hybrid from the first day.

For the conversation itself there were two options:

| | Encapsulate to the long-term KEM key in the first reply (chosen) | Sign the handshake |
|---|---|---|
| Quantum-safe authentication | from the first reply on; the reply is unreadable to an impostor | from the first message |
| Proof for third parties | none | the recipient can prove that this account contacted them |
| Cost | 1.1 KB in the first chain | 3.4 KB in first messages |

### 3.4 An account key and a signed device list

v1 clients ask the user to approve each new device of each contact, because only the server says which devices exist. With a second device that would become a habit of tapping "approve". A signed list makes the question unnecessary and gives one safety number per person. WhatsApp and Matrix solve it in a similar way.

The first draft put the account key on every device, as Signal does, so that a lost phone costs nothing. Review showed the price: a removed or wrongly linked computer could sign itself back in, or reset the identity before the owner does. Now only the primary device has the key, and a recovery code on paper covers the lost phone. A delayed reset without the code was considered and dropped: an infected computer could start it while the phone is off.

### 3.5 Sealed sender: own construction and not HPKE

Go 1.27 has HPKE with X25519 + ML-KEM-768 (X-Wing). X-Wing is still an individual draft, and with HPKE a repeated random state would repeat key and nonce together. v1 deliberately hedged against that, and the handshake and the ratchet need our combiner anyway. One combiner is easier to review than two.

### 3.6 Attachments without an account

Uploading with a signed request would show the server "account A uploaded X, account B downloaded X". The recipient's contact token authorises the upload, as it authorises a message.

### 3.7 Two delivery tokens

The January audit (M5) showed that the v1 token stops nobody, because the server gives it to anyone. Splitting it means that strangers have a small, separate allowance, and that blocking someone works.

### 3.8 End-to-end receipts

v1 §12.16 says that server receipts add no link between a sender's messages. That does not hold when tokens are fetched together: one request with tokens for five recipients shows that one address writes to all five. Receipts inside the encryption avoid it. They have a problem of their own: "Careless Whisper" (arXiv 2411.11194) shows silent receipts being used to watch when a phone is active. Hence contacts only, real messages only, batching and a delay. They also need the `quiet` field, or every receipt would ring a locked phone.

### 3.9 Registration

The proposal was: three modes, invites with limited uses and expiry, stored as hashes, used up together with account creation, made by a command and not an endpoint, no shared password, no record of who invited whom, the mode shown before the proof of work. All of it is kept. Changes and additions:

- **Default `invite`.** A forgotten new server should not be open to everyone, and `closed` would not let the operator create the first account.
- **Guessing:** 128-bit codes, and the invite is checked only after the proof of work.
- **Errors:** one answer for every bad code. The invite is checked before the username and is not spent if the name is taken.
- **Logs:** codes travel in the request body only, links carry them after `#`, the command works by id.
- **No record** includes time of use. Used-up rows are deleted. An operator who gives one code to one person can still draw a conclusion, and no design prevents that.
- **Lost response:** the client asks for its own id first and so can tell "my registration went through" from "my invite was stolen".
- **v1 registration is switched off together with the start of v2.** Otherwise it would remain open beside the setting.
- **Labels:** a name in an invite label together with the day an account was created is a record of who was invited. The command warns about it.
- **The switch works at once**, without a restart.
- **`closed` also stops unused invites,** so it works as an emergency switch.
- **Federation:** the setting limits accounts, not incoming messages.

Invites created by users are not included. They would need a record of who invited whom.

## 4. Rejected

| Idea | Why not |
|---|---|
| ML-KEM without X25519 | ML-KEM is young. Every European body asks for a hybrid. |
| ML-DSA-87 or SLH-DSA for the account key | 4.6 KB and at least 7.8 KB per signature. ML-DSA-65 is category 3, and the account key can be replaced. |
| One Keystore key with ten uses for the PIN | The interface description expects hardware to enforce only a limit of one. |
| Signing requests classically and only identities hybrid | Saves 4.5 KB on rare requests and leaves "delete my account" protected by Ed25519. |
| A random salt in every message header against a repeated chain after a restored copy | 16 bytes and a changed format for a case that the start counter mostly catches and the sealed layer hides. Candidate for the next suite. |
| Finding an account by the recovery code alone, through a lookup by key | One more public lookup on the server, to save typing a username. The server address has to be entered anyway. |
| A server-signed statement "username = key" in the first message, to avoid a lookup | 3.4 KB more and a server key to manage, to hide something that the source address shows anyway. |
| Deriving ratchet keys from the signed prekey, as in v1 | Gives nothing beyond `DH3`, and mixes two roles of one key. |
| Separate thumbnail upload | A second object per photo that shows it is a photo. |
| An option to ignore certificate errors | Such options reach release builds. |

## 5. Decisions by the maintainer

Decided on 1 January 2027. Nothing is open.

| Question | Decision | Reason and price |
|---|---|---|
| Who holds the account key? | Only the phone, plus a recovery code on paper. | A hacked or wrongly linked computer can be removed for good. Whoever loses both the phone and the paper needs a new account. |
| How is the desktop client unlocked? | A passphrase at start, a PIN while it runs. | A 6-digit PIN on a computer falls in hours to someone with a copy of the disk. |
| Erase the data after 10 wrong PINs? | Yes, with growing waits between attempts. | It stops anyone who has the phone in hand. Against someone with root it helps only if the phone counts attempts in hardware, which has to be tried on a real phone. |
| What does a locked client decrypt? | Nothing, so "delivered" appears only after unlocking. | Otherwise keys stay in memory on a locked phone. |
| What appears after the duress PIN? | The welcome screen; the local profile is deleted. No decoy account. | A fake account is separate work and easy to test. |
| When does a changed key stop sending? | Only if the contact was verified before. | Frequent warnings teach people to dismiss them. |
| How long can a message be changed? | Edited for 24 hours, deleted for both sides at any time. | |
| Is there a "read" status? | Not in the first version. | |
| What does a second device see? | History from the moment of linking. | |

## 6. Review

Two reviewers who had not written the draft went through it separately, one for the cryptographic protocol, one for client, server and operations. Both were AI agents, so this does not replace an outside review. They reported 5 critical and 23 high findings. A third agent then checked the corrections and found 2 more critical and 10 high ones, mostly in the new account recovery and linking. Those are corrected too, but the last round of corrections was checked only by their author. The findings that changed the design most:

| Finding | Change |
|---|---|
| A first message sent late could never be decrypted, and the client could stay on that dead session for good | §5.2, §5.5, §5.6: short life for unanswered sessions, only proven sessions are preferred, recovery |
| Contacts could never learn about an identity reset | §5.3, §3.8: fetch on mismatch, follow the chain, warn |
| A removed device could sign itself back in | §3.3, §3.5: account key only on the primary |
| The phone's "10 guesses in hardware" would in practice be counted in software | `CLIENT_SECURITY.md` §3.2: ten single-use keys, no claim before a test |
| A server could order clients to erase themselves | §3.7 |
| Found while implementing: a forged first message with the same generation could replace a confirmed session. Fixing only that left dead ends and lost messages. | §5.5 to §5.7 rewritten twice, see §3.2 |
| The rewritten rules still lost messages, partly without an attacker: in one schedule 264 of 865 messages to a contact who was offline disappeared without a trace | §5.5: limit on the sending side; answers are repeated; an own start never replaces a session that works |
| A forged receipt could make messages that a forger had caught disappear for good; an unanswered start every day filled the queue of a device that stays away; an invisible answer every minute showed when a phone was on | §5.5, §5.7, §9.3: receipts wait for confirmation, limits for repeats and answers |
| After an operator restored a backup, accounts could be stuck for good | §14.2, §3.5: the server keeps a journal of signed account changes outside the database; versions may jump; devices repair what they can |
| On a server that was set back, a reset with a replaced code splits the account for good, and number checks could refuse an honest repair for good (a model with 111 000 schedules, by somebody who wrote neither text nor code) | §3.3, §3.6: a question before every reset; a restore compares only what a contact compares |
| Limits for jumps of the list version let somebody with a leaked recovery code lock the owner's reset out at contacts for good | §3.3, §3.6: no limits; after a reset nobody compares numbers with the old key's list |
| An identity reset left the thief's copied device keys working | §3.6: a reset replaces everything |
| The linking digits could be matched by trying, and the contact list left the phone before they were compared | §12.1: commit and reveal, two steps |
| The clean-up after a duress erase could destroy a healthy account | `CLIENT_SECURITY.md` §4.2 |
| A real contact could put someone else's name on a message | §7 |
| Receipts would ring the phone as "New message" | §11.3, §14.3 |
| Announcing a new token to everyone at once would show the server the contact list | §11.1 |
| A power failure could make a message key repeat | `CLIENT_SECURITY.md` §2 |

## 7. Sources and how they were checked

Documents were read through a tool that extracts and summarises pages, not as full texts. Sizes and API behaviour were also checked against Go 1.27.5 and SQLite 3.45. Nothing was run on an Android phone, and which phones enforce single-use keys in hardware could not be found out. Before implementation, the composite signature constants must be taken from the published RFC.

- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf), [SP 800-56 revision notice](https://csrc.nist.gov/news/2026/nist-to-revise-key-establishment-recommendations)
- [BSI TR-02102-1 2026, overview](https://postquantum.com/security-pqc/bsi-tr-02102-cryptographic-guideline-update/), [ANSSI position, overview](https://postquantum.com/security-pqc/anssi-france-hybrid-pqc-position/), [ECCG mechanisms 3.0, overview](https://postquantum.com/security-pqc/eucc-ml-kem-hybrid-rules/). These three are secondary sources.
- Signal: [PQXDH rev. 3](https://signal.org/docs/specifications/pqxdh/), [Double Ratchet rev. 4](https://signal.org/docs/specifications/doubleratchet/), [ML-KEM Braid rev. 1](https://signal.org/docs/specifications/mlkembraid/)
- [Apple, iMessage with PQ3](https://security.apple.com/blog/imessage-pq3/)
- [IETF LAMPS composite ML-DSA signatures](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) (draft 19, in the RFC Editor queue), [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (individual draft 11)
- [Go 1.27 release notes](https://tip.golang.org/doc/go1.27), [Android TLS post-quantum rollout](https://developer.android.com/blog/posts/securing-androids-network-connections-for-the-quantum-era), [JEP 527](https://openjdk.org/jeps/527)
- Android: [foreground service types](https://developer.android.com/guide/components/fg-service-types), [Android 15 boot restrictions](https://developer.android.com/about/versions/15/changes/foreground-service-types), [limited-use Keystore keys](https://gitlab.e.foundation/e/os/android_frameworks_base/-/commit/892c82e0f284ef9add4faad9f4cec8cfa2cace42) (a mirror of the Android source)
- [UnifiedPush for developers](https://unifiedpush.org/developers/intro/)
- [Careless Whisper](https://arxiv.org/abs/2411.11194), [Google on attacks through Signal's linked devices](https://cloud.google.com/blog/topics/threat-intelligence/russia-targeting-signal-messenger)
- [PURBs and Padmé](https://arxiv.org/abs/1806.03160v2), [GrapheneOS on its duress PIN](https://discuss.grapheneos.org/d/15766-invoking-duress-pin-displays-wrong-pin-why/2)
