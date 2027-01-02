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

## Commands

With Compose, put `docker compose exec server` in front. The commands talk to the database, and a running server follows at once.

```
quietly-server admin registration show | open | invite | closed
quietly-server admin invite create [--uses 1] [--expires 7d] [--label TEXT]
quietly-server admin invite list
quietly-server admin invite revoke <id>
```

`create` prints the code once. Hand it over in person or through a channel you trust. At most 100 uses and 90 days. Do not write names into labels: together with the day an account was created, a label says who was invited. `closed` also stops invites that were handed out already. None of the modes touches existing accounts.

There is no command to read, reset or take over an account. The server cannot do it.

## Restoring a backup

Restore only if there is no other way, and use a recent backup. An older database brings back things that were meant to be gone:

- **Devices that somebody removed**, for instance because they were stolen. They can fetch messages again until the owner changes the device list.
- **Accounts that were deleted**, and contact tokens that were ended.
- **Invites that were used or revoked**, and the registration mode of that time.
- One-time keys that were used since. They are handed out a second time.
- Accounts that were made since the backup are gone, and messages to contact tokens that were replaced since are refused.

Clients remember the newest device list that they have seen and refuse an older one. So every account whose list changed since the backup shows an error, and lists also change every 30 days by themselves. An account that is **one** change behind is repaired when its app sends its current list once more. One that is further behind cannot be repaired with protocol v2 as it is: its owner has to register a new account under another name.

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
```

Then tell people to look through their devices in the app, and to remove again what they had removed.

Attachment files without a row in the database are removed at the next start.

## Upgrading from a server with protocol v1

v1 accounts cannot be carried over, and v1 apps stop working. Everybody registers again with a v2 app, so upgrade when that app is ready.

1. **Backup:** `docker compose exec -T postgres pg_dump -U quietly -Fc quietly > ../before-v2.dump`. Keep it outside the repository, and delete it once you are sure.
2. **Get the code** and add to `.env`:
   - `SERVER_HOSTS=chat.example.org`, your name without `https://`. The server does not start without it.
   - `SERVER_PORT=8080`, only if the server does TLS itself and there is no proxy on the same machine. The default is now `127.0.0.1:8080`.
   - `POW_DIFFICULTY` may be at most 26.
   - `ATTACHMENT_TOTAL_MB`, if 20 GB is not right for the disk.
   - Everything that starts with `TRUST_`, `OTP_`, `RECEIPT_` or `SPK_`, and `V1_TEST_ROUTES`, `PUSH_ALLOW_INSECURE_DEV`, `WS_ALLOWED_ORIGINS`, can go.
3. **Stop the old version:** `docker compose down --remove-orphans`. Without `-v`, which would delete the data. The trust service and the gateway are not part of this version.
4. **Start:** `docker compose up -d --build`. The step `migrate` brings the database to version 14. **0013 deletes the v1 tables.** The volume `quietly_attachments` is created.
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
