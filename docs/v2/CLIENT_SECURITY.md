# Client security, v2

**Status:** design for `quietly-client`, approved on 1 January 2027, not implemented yet. Protocol terms refer to [`api/v2/PROTOCOL.md`](../../api/v2/PROTOCOL.md).

## 1. What is stored where

| Item | Place | Protected by |
|---|---|---|
| Messages, search index, contacts and pins, sessions, private keys, attachment keys | one encrypted SQLite database | database key `DEK` |
| Attachments | separate files, still in the encrypted form in which they were downloaded | keys in the database |
| `DEK` | lock file, wrapped (§3) | PIN or passphrase, plus a key in the phone's Keystore |
| Wake token, server address, Web Push keys and a changed push endpoint, attempt counter, language and theme | small separate file | Keystore key without user authentication on Android; owner-only file on desktop |

`DEK` is 32 random bytes, created once. Changing the PIN re-wraps it and does not re-encrypt the database. Erasing every wrapped copy makes the database and the photos unreadable, which is what the duress PIN does.

Nothing is included in Android backups (already so in the manifest). Logs never contain content, names, ids or tokens.

## 2. Message store

SQLite with page-level encryption on both platforms, opened with the raw `DEK`, never a passphrase. This replaces the single profile file that is rewritten on every change.

- **Tables:** `account`, `contacts`, `devices` (pinned records and lists), `sessions` (the exported blob from quietly-crypto), `prekeys`, `messages`, `reactions`, `attachments`, `outbox`, `deliveries` (per message, device and session: sent, receipted), `held`, `pending_refs`, `message_ids` (also of deleted messages), `processed_envelopes`, `seen_handshakes`, `peer_state` (§5.5 of the protocol), `account_history` (reset statements, current list and records, on every own device), `settings`.
- **Receiving:** session state, message, search entry and dedup record are written in one transaction. The envelope is acknowledged after the commit. A duplicate whose key is already used is acknowledged as well.
- **Sending:** the new session state and the **finished sealed blobs** for all target devices go into `outbox` in one transaction before the network call. A retry after a network error sends the same bytes. Sending a message again under §5.7 of the protocol is a new envelope with a new key and the same message id.
- **The commit must really be on disk.** Keys and nonces are derived from the chain, so a commit that disappears in a power failure would make the next message reuse both. The database runs with `synchronous = FULL`, and the app reads the setting back after opening. If a commit fails, the session in memory is thrown away and loaded again from the database.
- **Restored copies:** a desktop profile restored from a disk image or virtual machine snapshot would reuse keys too. A counter in a local file would be restored with it, so the comparison is with the server: the start counter of protocol §14.2. It finds a copy that is older than the last check, which happens at every start and connection and once an hour. Sessions from an old copy are only used for decryption.
- **Search:** an FTS5 index in the same database, so it is encrypted with it. Tokenizer `unicode61`, prefix indexes for 2 and 3 characters, query by beginning of words. Text and query are normalised to NFC first; otherwise `ї` typed as two code points is not found. Checked with SQLite 3.45: case-insensitive for Ukrainian including `Ї`, `Є`, `Ґ`, and `й`/`и`, `ї`/`і` stay different letters. It finds "квартира" from "кварт" but does not know word forms, so "квартирі" does not find "квартира". Search runs on the device only.
- **Deleting:** `secure_delete` on, the FTS5 `secure-delete` option on, attachment file removed, write-ahead log checkpointed with `TRUNCATE`.
- **Library:** needs a short test before the choice: raw key, FTS5, `synchronous`, Android with 16 KB pages, desktop JVM on Linux, macOS and Windows, maintained releases. Candidates are `toxicity-io/sqlite-mc` (one library for Android and JVM, FTS5 compiled in) and Zetetic `sqlcipher-android` with a SQLCipher-compatible JDBC driver on desktop.

## 3. Unlocking

### 3.1 What a PIN can and cannot do

A 6-digit PIN has a million values. Argon2id alone does not save it: with 64 MiB and 3 passes one guess took 0.3 s on one core of the test machine, so all PINs take about 3.5 days on that core and hours on a few machines. **A PIN is safe only where hardware limits the number of guesses.** What that means per attacker:

| Attacker | 6-digit PIN on a phone | PIN on a desktop |
|---|---|---|
| has the device in hand, no root | safe: 10 attempts with delays | safe while the app runs (§3.4) |
| has a copy of the storage only | safe: each guess needs a key that stays in the phone | **not safe**, hence a passphrase |
| has root on the locked phone | safe **only if** the phone counts key uses in hardware (§3.2), otherwise falls within hours | not applicable |

Therefore the PIN field also accepts letters, and the app recommends a longer PIN or a passphrase to anyone who expects the third attacker.

### 3.2 Android

```
S        = Argon2id(PIN, salt, 64 MiB, t = 3, p = 1)          salt stays for the life of the store
K_1…K_10   attempt keys: HMAC-SHA256 keys in Android Keystore, each usable once
slot key = HKDF-SHA256(HMAC(K_i, S) || S, info = "quietly/2 unlock-slot" || i)
```

`DEK` is wrapped separately under each attempt key. The first attempt uses `K_1`, the second `K_2`. After ten wrong attempts no key is left that can open anything. After a correct PIN the used pairs are replaced by new keys with **new** aliases and new wraps; the others stay as they are. The new lock file is in place before old keys are deleted.

**Why ten keys and not one key with ten uses.** Android lets an app limit the uses of a key (`setMaxUsageCount`, API 31). According to the KeyMint interface description, secure hardware is expected to enforce this only for a limit of **one**; for higher limits the count is kept in software, where root can reset it by restoring a file. To wrap `DEK` under a single-use key without spending that use, the app generates each `K_i` itself, computes what it needs, imports the key into Keystore with a limit of one, and wipes its copy.

- Keys go to StrongBox if it supports this, otherwise to the TEE.
- The app claims a hardware limit only if the phone reports `FEATURE_KEYSTORE_SINGLE_USE_KEY` or `FEATURE_KEYSTORE_LIMITED_USE_KEY` **and** a test key shows the limit in its hardware-enforced properties. Otherwise settings say that the count is kept in software.
- **Not proven yet.** Whether ten imported single-use keys can exist at once in secure storage, and on which phones, has to be tried on real devices before this is built (piece K0 of the plan). Until then the third row of the table counts as "falls within hours". Below API 31 (the app supports 26 and later) there is never a hardware count.

Attempts and delays:

| Wrong attempts | 1–3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|
| Wait before the next one | none | 30 s | 1 min | 5 min | 15 min | 1 h | 3 h | erased |

Counter, boot count and both clocks are kept in the small file; after a restart the current wait begins again. The waits make an accident by a child unlikely; someone who keeps trying for five hours does erase the account. The **recovery code** (protocol §3.5) brings back the identity afterwards, not the messages.

**Erase after 10 wrong attempts** is a setting, on by default. Off means ordinary Keystore keys without a use limit, and waits that stay at 3 hours.

PIN rules: 6 digits or more, or any text. Repeated, sequential and similar ones are refused. It is set in the app and has nothing to do with the phone's PIN; the app says not to reuse that one.

**PIN prompts inside the unlocked app** (linking, security settings, showing the recovery code) compare `S` with the value stored in the open database. They use no attempt key, but errors count in the same counter with the same waits. Three in a row lock the app, and a lock caused this way deletes the biometric key, so that a forced finger does not buy new guesses. The duress PIN works there too and erases.

### 3.3 Biometrics

Optional and **off by default**. They wrap `DEK` a second time under a Keystore key that requires a strong (Class 3) biometric for each use and becomes invalid when a new one is enrolled. On some phones that includes the face, which is even easier to take by force; the setting says so.

Even when on, the PIN is required after a restart, after 24 hours without it, after 3 failed scans, after "Lock now", and when fewer than 5 attempt keys are left. At each of these moments, and when the attempts run out, the app **deletes** the biometric key and its wrap and makes new ones after the next PIN. That these moments are noticed is the app's doing and not the hardware's: root together with the user's finger gets in.

### 3.4 Desktop

Most desktops give an application no usable secure hardware. Therefore:

- At start the app asks for a **passphrase**: at least 12 characters, with a button that suggests six random words (about 77 bits). `DEK` is wrapped with Argon2id at 256 MiB, t = 3, p = 4. What protects a stolen disk is this passphrase and nothing else, and the settings screen says so.
- After that an app **PIN** locks and unlocks the running app. When it locks, the app reads `S_pin` from the database, closes the database, and keeps in memory only `DEK` wrapped under a key from `S_pin`. After 5 wrong attempts that copy is wiped and the passphrase is needed. This protects against someone at the desk. It does not protect against malware or a memory dump, which needs at most a million guesses.
- TPM 2.0 and Secure Enclave can later make a PIN at start reasonable. Not in this wave.

### 3.5 Locking

Options: at once, 1, 5 (default), 15, 60 minutes after leaving the app.

- **Android freezes background apps,** so a timer inside the app does not fire. "At once" wipes the key when the app leaves the screen, except while it waits for a picker or camera that it opened itself (at most 2 minutes). Longer settings use a system alarm, and the app also checks the elapsed time whenever it runs again. With the phone in deep sleep the lock can come several minutes late. Until then the key is in the memory of a frozen process.
- It also locks after a phone restart and with "Lock now" in the app menu and in the connection notification, if there is one.
- **Desktop** counts time without input in the app, visible or not, and locks with the system's screen lock and on suspend. Noticing those from a JVM needs a solution per system; without it the input timer remains.
- Locking closes the database, frees all session handles, wipes `DEK` and clears decoded images and the chat screen. Uploads stop and continue after unlocking. Wiping in a JVM process is best effort.

The lock screen shows no username, no picture and no count. PIN and chat screens set `FLAG_SECURE`, so they do not appear in the recent-apps view. Input fields ask the keyboard not to learn.

## 4. Duress PIN

A second PIN, set in settings. Entered on the lock screen, it deletes the local profile and everything in it, and the app then looks freshly installed.

### 4.1 Lock file

```
header = "QLK2" || store id (16) || Argon2 parameters || salt (16) || alias of the biometric key (16)
body   = 10 pairs: alias of the attempt key (16) || two slots in random order
slot   = nonce (24) || XChaCha20-Poly1305(slot key, payload, AAD = header without the biometric alias || i || alias)     24 + 33 + 16 bytes
payload (33) = kind (1: open, 2: erase) || DEK, or 32 random bytes
```

Every attempt derives one key and tries both slots of its pair, so a normal and a duress unlock take the same path until the payload is read. Without a duress PIN the second slot is random bytes. A pair is always replaced as a whole, both slots and the alias, so that comparing two copies of the file does not show which slot is unused.

`S` of both PINs is stored inside the encrypted database, because new attempt keys need a wrap for both. The salt never changes, so changing the main PIN leaves the duress PIN working. The two must differ and be of the same kind (digits or text).

### 4.2 What happens

1. Delete the ten attempt keys and the biometric key from Keystore. From here on the old data cannot be read on this phone by anyone.
2. Delete the lock file, every database, log, attachment and cache, the small file with the wake token and push keys, and the key that protects it. Cancel notifications, stop the connection, remove conversation shortcuts.
3. Show the **welcome screen**, as after installation. No local profile is left, and both PINs are gone.

Step 1 should take a fraction of a second, which K0 has to measure. Large files are deleted in the background while the welcome screen is already there.

**Clean-up at every start.** If the lock file is valid and none of its attempt keys exists, the data is unreadable for good: the app finishes step 2 and shows the welcome screen. That covers a process killed at any point after step 1, and ten wrong attempts. If there is no lock file but there are leftovers of a store whose keys are gone, they are deleted too. Clean-up follows strict limits, because a mistake here would destroy a healthy account:

- it deletes only Keystore aliases with the app's `attempt/` and `bio/` prefixes that the lock file does not name;
- it holds the same process-wide lock as everything that writes the lock file, and finishes its key step before the first unlock, so it cannot run into an unlock that is replacing keys;
- if the lock file is missing or cannot be parsed while attempt keys still exist, it deletes nothing and shows an error.

An empty decoy account was considered and rejected for this wave: it is separate work, and a fake account is easy to test.

### 4.3 What it erases and what it does not

| Erased | Not erased |
|---|---|
| keys, messages, search index, contacts, photos and files in this app on this device | **other linked devices**: they keep everything and go on receiving |
| this device's ability to receive | the account, username and queued ciphertext on the server |
| all messages everywhere, **if this was the only device**. With the recovery code the identity can be restored, the messages cannot. | the other person's copies; photos saved to the gallery, files opened in other apps, screenshots |

Honest limits, shown when the PIN is set:

- **It is not invisible.** A welcome screen right after a PIN tells an attentive person what happened, and an examiner sees traces of a recent deletion. What it guarantees is that the data is gone. GrapheneOS says the same about its own duress PIN.
- **During a wait** after wrong attempts the duress PIN has to wait too.
- **Flash storage** may keep old blocks. They hold ciphertext, and on Android the keys that could open them were in Keystore and are deleted. If the hardware does not guarantee deletion, a laboratory could in theory restore an old key file.
- **An unlocked phone** is past this protection, apart from the prompts of §3.2. So is a person who knows about the feature and keeps asking.
- Nothing is sent to the server or to contacts. It works without a network and warns nobody.

Setting a duress PIN requires the main PIN and confirming a text with the limits above.

### 4.4 Desktop

Setting it up asks for a duress passphrase (at start) and a duress PIN (for the running app) together. The running, locked app keeps two wraps in memory like a pair of slots. Step 1 there means overwriting the lock file. It is **weaker**: no hardware key is destroyed, so a copy of the disk made earlier opens with the old passphrase, and old blocks of the lock file may survive on an SSD. It helps against someone at the keyboard and not against a copy.

## 5. Background delivery on Android

While the app is locked it has no keys. It learns only that something is waiting (§14.3 of the protocol) and shows one notification: **"New message"**, with no name, text or count. It is replaced and not stacked, and opens the PIN screen. The same text is used while the app is unlocked in the background, as agreed.

Receipts, reactions and copies from the user's own computer are marked quiet by the sender and wake nothing. Reminders after 15 minutes, 1 hour and 6 hours make no sound. The text can still be wrong in rare cases, for instance when the message comes from a blocked person: a locked app cannot know.

Consequences: messages are downloaded and decrypted at unlock, and the sender sees "delivered" only then.

Two ways to be woken, chosen at first start:

1. **UnifiedPush**, if a distributor is installed. No permanent connection, best for the battery. If its address changes while the app is locked, the app uses way 2 until the next unlock.
2. **Own connection:** a foreground service with the wake socket and a silent permanent notification. Service type `specialUse`. Not `dataSync`: Android 15 forbids starting it at boot, and a messenger that tries crashes in a loop. `remoteMessaging` is documented for moving a user's texts between their devices, which this is not. The server sends the pings. How often they are needed, and what that costs in battery, has to be measured on a phone. The app asks to be exempt from battery optimisation and explains why. Google Play reviews `specialUse` by hand, which matters only if the app goes there.

Android 13 and later need the notification permission; the app asks when the user finishes the first chat setup and not at first launch.

## 6. Testing against a local server

| Case | How |
|---|---|
| Desktop, server on the same machine | `http://localhost` with `QUIETLY_ALLOW_INSECURE_LOCAL=1` when started from Gradle (`:app:run`) or from a development package |
| Phone by USB | `adb reverse tcp:8080 tcp:8080`, then `http://localhost:8080` in a debug build. Nothing travels over the network. **Recommended.** |
| Phone by Wi-Fi | debug build, `http://` to a private IPv4 address, link-local address or the emulator's `10.0.2.2` |
| Testing TLS itself | debug build with a local certificate authority installed on the phone (`debug-overrides` in the network security configuration) |

Today the branch that accepts `http://localhost` is in shared code and in every desktop build. In v2 the rule for allowed addresses is passed in from outside: shared code knows only `https://`, and the permissive rule is in the Android debug source set and in a desktop development target. Release builds do not contain it. CI builds the **release** APK and desktop package, checks the manifest, and checks that `http://localhost` is refused.

The debug build has its own application id and a red "HTTP, test build" bar on every screen. **There is no option to ignore certificate errors in any build.**

## 7. Images from other people

Decoding a picture is the most exposed code in the app. Rules are in protocol §10.5: accepted contacts only for automatic download, detection by content, pixel limit before decoding, platform decoders.

## 8. What this changes on screen

- PIN setup and entry (digits or text), duress PIN setup with its limits, "this phone counts attempts in hardware: yes or no", waiting time between attempts.
- **Recovery code:** shown with its **date** at registration with "write both down", again in settings after the PIN, and an entry screen for it, on a computer and on a fresh installation. A fresh installation also asks for the server address and the username, because after a reset the account cannot be found from the code alone (protocol §3.5). Both screens say so, and the user confirms which linked devices stay. After a restore the app asks whether the lost phone was locked, and recommends a reset when in doubt.
- **Before a reset:** "Is there a newer recovery code than the one from [date]?" If yes, no reset (protocol §3.6).
- **Device numbers:** the signed list holds no device names, because contacts and the server can read it. The restore screen therefore shows number and date of linking, and every device shows its own number in Settings.
- Desktop: passphrase at start, PIN for a running app.
- Message requests for unknown senders: accept, delete, block. No photos until accepted.
- One safety number per contact and not per device. A grey line in the chat when a contact adds a device. When a safety number changes: a notice in the chat, and a stop on sending only if the contact was verified before (protocol §3.8).
- "Delivered" depends on the other person unlocking. There is no "read" in the first version.
- "Send as file" warns about hidden data. A photo is shown blurred until it is downloaded, with "expires in …" if it was not.
- Linked devices: QR on the new device, scan and PIN on the phone, the same six digits on both, permanent notice after linking. Only the primary device, normally the phone, can link and remove.
- Registration: a screen for the invite code (typed, scanned or from a link) before the username, and a message when registration is closed.
- The welcome screen after a duress erase.
- The approved mockups assume that 6 digits are always enough on Android because of the hardware. That holds against someone without root. The PIN field there also has to accept letters, and the recovery code, the digit comparison and the hardware note are not in the mockups yet.
