# Running a Quietly server

For whoever runs the server. What the server can and cannot see is in [THREAT_MODEL.md](THREAT_MODEL.md).

## Checklist for a server that others can reach

**Names and TLS**

- [ ] `SERVER_HOSTS` is the name that people type into the app, for example `chat.example.org`. It is part of every signature and of every account. **An account belongs to the name under which it was created**, so choose one and keep it. With several names, the first one appears in invites.
- [ ] TLS 1.3 only, by a proxy in front ([`deploy/nginx`](../deploy/nginx)) or by the server itself (`TLS_CERT_FILE`, `TLS_KEY_FILE`). The server notices a renewed certificate within a minute.
- [ ] The key exchange holds against a later quantum computer:
      `openssl s_client -connect chat.example.org:443 -groups X25519MLKEM768 </dev/null` must connect (the `openssl` that asks has to be 3.5 or newer as well). nginx needs OpenSSL 3.5 or newer for it. The server's own TLS always offers it.
- [ ] The server itself is not reachable without TLS. Compose listens on `127.0.0.1:8080` only, for a proxy on the same machine. Set `SERVER_PORT=8080` only if the server does TLS itself.

**Proxy**

- [ ] `TRUSTED_PROXIES` lists exactly the proxy's address as the server sees it. Without it all clients share one allowance. With too much in it, clients can choose their address.
- [ ] The proxy **replaces** `X-Forwarded-For` and does not append to it.
- [ ] `/v2/wake` has a read timeout above 15 minutes. Otherwise locked phones lose their connection all the time.
- [ ] `client_max_body_size` is at least `1m`.
- [ ] The proxy passes on the name as the client wrote it, with the port: `proxy_set_header Host $http_host`.
- [ ] The error log of the proxy does not collect addresses either: nginx writes the client and the path for every request that fails, so use `error_log … crit`, which leaves only rare ones.
- [ ] Access logs are off or short-lived: a log with addresses and times is the metadata that the protocol tries not to collect. Never log request headers or bodies. Tokens, attachment ids and link ids travel in headers.

**Who may register**

- [ ] `quietly-server admin registration show` says what you expect. A new server is on `invite`.

**Data**

- [ ] PostgreSQL is not reachable from outside and has a password of its own, not the default. `POSTGRES_PASSWORD` counts only when the volume is created. For an existing one, run `docker compose exec postgres psql -U quietly -c "\password quietly"`, which asks for the new password, write it into `DATABASE_URL` (special characters percent-encoded) and `POSTGRES_PASSWORD`, and run `docker compose up -d`. In `.env`, write `$$` for `$`. On another machine, use `sslmode=verify-full`. The server opens up to 16 connections, or more with `pool_max_conns` in the URL.
- [ ] `ATTACHMENT_TOTAL_MB` fits the disk with room to spare. Above it uploads are refused and messages go on. A disk that is full stops everything.
- [ ] `ATTACHMENT_DIR` is used by one server process only.
- [ ] Database backups exist, are encrypted, and are deleted after a while. They hold waiting messages in encrypted form, intro tokens and metadata. Leave the attachments out: they expire anyway.
- [ ] The journal of account changes is **on another disk** than the database: set `JOURNAL_DIR` in `.env` to a directory there that belongs to user 10001 (`install -d -o 10001 -g 10001 -m 700 /mnt/other-disk/quietly-journal`). With the default, a volume beside the database, it helps when a backup is restored but not when the disk is lost. See "The journal".

## Commands

With Compose, put `docker compose exec server` in front. The commands talk to the database, and a running server follows at once.

```
quietly-server admin registration show | open | invite | closed
quietly-server admin invite create [--uses 1] [--expires 7d] [--label TEXT]
quietly-server admin invite list
quietly-server admin invite revoke <id>
quietly-server admin journal forget      # only when the server does not start because of it, see below
```

`create` prints the code once. Hand it over in person or through a channel you trust. At most 100 uses and 90 days. Do not write names into labels: together with the day an account was created, a label says who was invited. `closed` also stops invites that were handed out already. None of the modes touches existing accounts.

There is no command to read, reset or take over an account. The server cannot do it.

## The journal

The server writes every accepted change of an account (registration, device list, restore, reset, deletion, tokens) into a file outside the database, `accounts.jsonl`, before it tells the app that the change was accepted. When it starts on a database that is older than the file, it checks the signatures of what is missing and applies it, before it accepts requests. So a restored backup does not bring back devices and account keys that were replaced since.

- **A write that fails** gives the app an error, and the app repeats the change. So a full or missing journal disk stops registrations and changes of accounts. Messages go on. Once the disk has room again, the server writes what is missing by itself.
- **Entries are kept for 90 days** (`JOURNAL_KEEP_DAYS`). That has to be longer than the age of the oldest backup that you would restore. Once a day at most, older ones are dropped, and for that the disk needs room for a second copy. Watch its size: a registration takes about 12 kB, a device list 10 to 30 kB. An account can change its list 300 times a day under one key, which is about 8 MB, and it can replace its key 10 times a day.
- **What is in it:** user ids, usernames, public keys, device lists, intro tokens, hashes of contact tokens, and when each change was made. No messages, no addresses, no invites. Accounts that were deleted stay in it until the time is over. Treat it like a database backup.
- **Copy it** as often as you like while the server runs. A copy may end in the middle of a line.
- **One server process** uses it, and the file `accounts.jsonl.lock` beside it makes sure of that. Do not edit it: every line carries a checksum over all before it.

The server does not start if the file is missing or does not go with the database, because going on would quietly lose what it is for. If the file is really lost, or if the message says that it does not reach back far enough, tell the server to go on with what there is. It then applies what the file has, or begins a new one:

```
docker compose run --rm --no-deps server admin journal forget
docker compose up -d
```

If the message says that the file is **damaged** and names a line, keep a copy and go on with the intact lines before that one. In the directory of the journal:

```
cp -p accounts.jsonl accounts.jsonl.damaged
head -n <line - 1> accounts.jsonl.damaged > accounts.jsonl
```

If the first line itself is not valid, move the file away instead. Then run the two commands above. Changes after that line are still in the database, unless you have just restored a backup.

After both, and after the server ran with `JOURNAL_FILE=off`, **make a new backup of the database**. The journal lacks something now, so older backups can no longer be restored without loss.

## Restoring a backup

Restore only if there is no other way, and use the newest backup.

With Compose, and with a dump that was made by `docker compose exec -T postgres pg_dump -U quietly -Fc quietly > ../quietly.dump`:

```
docker compose down
docker compose up -d --wait postgres
docker compose exec postgres dropdb -U quietly --force quietly
docker compose exec postgres createdb -U quietly quietly
docker compose exec -T postgres pg_restore -U quietly -d quietly < ../quietly.dump
docker compose run --rm migrate
docker compose run --rm --no-deps server admin registration closed
docker compose run --rm --no-deps server admin invite list      # revoke what you do not know
docker compose up -d
docker compose logs server | grep journal      # repeat until it says "applied the journal"
```

**Keep the journal where it is.** Do not delete or replace it with a copy from the day of the backup: its newest entries are what you need. The log then says how many entries were `applied`, `known` already, and `refused`. Refused ones are listed above that line. There should be none, unless the journal had a gap. A long journal takes a while, about a minute for 50,000 entries.

Some things come back or are lost even so:

- **Invites that were used or revoked** since the backup, and the registration mode of that time. That is why the steps above close the registration first. Open it again when the invites are right.
- **Messages** that waited at the time of the backup are delivered once more, which the apps notice, and those that arrived since are gone.
- **Prekeys:** one-time prekeys that were used since the backup are handed out a second time, until the app uploads new ones. A device that was linked since the backup cannot be written to until it has been online.

**Without the journal** an old backup can lock people out:

- Devices that somebody removed, for instance because they were stolen, are back until the account's main phone has been online. It repairs its account by itself: it sends what the server lacks.
- Accounts that were deleted are back, and usually nobody has a key any more to delete them.
- **Lost for good** are accounts that were registered after the backup, and accounts that were reset after it and have no device left. Their owners have to register again under another name.

Tell people to open the app on their phone, and to look through their devices.

Attachment files without a row in the database are removed at the next start.

## Upgrading from a server with protocol v1

v1 accounts cannot be carried over, and v1 apps stop working. Everybody registers again with a v2 app, so upgrade when that app is ready.

1. **Backup:** `docker compose exec -T postgres pg_dump -U quietly -Fc quietly > ../before-v2.dump`. Keep it outside the repository, and delete it once you are sure.
2. **Get the code** and add to `.env`:
   - `SERVER_HOSTS=chat.example.org`, your name without `https://`. The server does not start without it.
   - `SERVER_PORT=8080`, only if the server does TLS itself and there is no proxy on the same machine. The default is now `127.0.0.1:8080`.
   - `POW_DIFFICULTY` may be at most 26.
   - `ATTACHMENT_TOTAL_MB`, if 20 GB is not right for the disk.
   - `JOURNAL_DIR`, a directory on another disk than the database, if the machine has one. It has to belong to user 10001.
   - Everything that starts with `TRUST_`, `OTP_`, `RECEIPT_` or `SPK_`, and `V1_TEST_ROUTES`, `PUSH_ALLOW_INSECURE_DEV`, `WS_ALLOWED_ORIGINS`, can go.
3. **Stop the old version:** `docker compose down --remove-orphans`. Without `-v`, which would delete the data. The trust service and the gateway are not part of this version.
4. **Start:** `docker compose up -d --build`. The step `migrate` brings the database to version 15. **0013 deletes the v1 tables.** The volume `quietly_attachments` is created, and without `JOURNAL_DIR` also `quietly_journal`.
5. **Proxy:** take over the new `location = /v2/wake`, `Host $http_host` and the log settings, then `nginx -t && systemctl reload nginx`.
6. **Check:** `curl https://chat.example.org/v2/server` shows `"registration":"invite"`, and the command from the checklist connects with X25519MLKEM768.
7. **Create the first invite:** `docker compose exec server quietly-server admin invite create`.

**Going back:** v2 accounts that were made in the meantime are lost.

```
docker compose down
git checkout <the old version>
docker compose up -d --wait postgres
docker compose exec postgres dropdb -U quietly --force quietly
docker compose exec postgres createdb -U quietly quietly
docker compose exec -T postgres pg_restore -U quietly -d quietly < ../before-v2.dump
docker compose up -d --build
```

and the old `.env` and proxy configuration.
