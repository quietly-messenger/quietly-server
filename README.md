# Quietly server

Server-side of [Quietly](https://github.com/quietly-messenger) — a messenger with Telegram-level UX and a Signal/Matrix-level security model. This repo is the home server: account and device registry, encrypted message store-and-forward, and (eventually) federation.

The server never sees plaintext. It stores and routes ciphertext and device keys, and that's it. All encryption/decryption happens on the client.

> **Status:** protocol v2 is implemented: accounts with signed device lists,
> post-quantum hybrid keys, sealed messages, encrypted attachments, waking
> locked phones, invites. Federation is off until it has been moved to v2. Not
> yet a stable release, and the protocol has had no outside review.

## Contents

- [Architecture](#architecture)
- [Tech stack](#tech-stack)
- [Getting started](#getting-started)
- [Project layout](#project-layout)
- [Configuration](#configuration)
- [API](#api)
- [Security](#security)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Architecture

The server handles:

- **Accounts and devices.** A username without phone or e-mail. The account key, which only the user has, signs the list of the account's devices; the server stores the list and cannot add a device.
- **Messages.** Encrypted envelopes wait in one queue per device until the device acknowledges them, for 30 days at most. The server does not learn who sent them.
- **Attachments.** Encrypted photos and files up to 100 MB, uploaded in parts, kept for 45 days.
- **Waking a locked phone** over a connection of its own or UnifiedPush, without a word about why.
- **Registration control.** Open, by invite, or closed.

Groups, calls and encrypted backups are planned and not implemented. Federation exists only as a trust service and a library from protocol v1 (`docs/FEDERATION.md`); they are not part of the deployment.

## Tech stack

- **Go** — backend language
- **chi** — HTTP routing and middleware
- **PostgreSQL** — primary datastore
- **JSON** — wire format, with binary structures from [quietly-crypto](https://github.com/quietly-messenger/quietly-crypto) inside
- **Docker Compose** — local development and deployment

## Getting started

### Prerequisites

- Go 1.27.5
- Docker and Docker Compose
- `golang-migrate` CLI, installed as `migrate`:
  ```bash
  go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest
  ```

### Run the full stack with Docker

Docker Compose runs PostgreSQL and the home server. quietly-crypto is pinned
by commit in `go.mod`, so this repository is all you need:

```bash
git clone https://github.com/quietly-messenger/quietly-server.git
cd quietly-server
cp .env.example .env   # DATABASE_URL already points at the `postgres` service

docker compose up --build
```

This runs the migrations and starts the server on `127.0.0.1:8080`. Before others can reach it, go through the checklist in [`docs/OPERATING.md`](docs/OPERATING.md), which also explains the upgrade from protocol v1.

### Run locally (without Docker)

```bash
git clone https://github.com/quietly-messenger/quietly-server.git
cd quietly-server
cp .env.example .env
```

In `.env`, set `SERVER_ADDR=127.0.0.1:8080`, a writable `ATTACHMENT_DIR`, a `JOURNAL_FILE` in a writable directory (or `off`), and a database on this machine:

```
DATABASE_URL=postgresql://quietly:quietly@localhost:5432/quietly?sslmode=disable
```

```bash
docker run -d --name quietly-db -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=quietly -e POSTGRES_PASSWORD=quietly postgres:16-alpine
make migrate-up
make run
```

The server itself reads only the process environment; it never opens `.env`. Locally, the `Makefile` loads `.env` and exports it before running. In deployment, configuration comes from systemd `Environment=` or whatever supervisor you use — no `.env` file is involved.

### Registration

A new server takes new accounts only with an invite. The operator hands out invites and switches the mode without a restart:

```bash
docker compose exec server quietly-server admin registration show
docker compose exec server quietly-server admin registration open    # or: invite, closed
docker compose exec server quietly-server admin invite create        # one use, 7 days
docker compose exec server quietly-server admin invite list
```

### Common commands

```bash
make run          # run the server locally
make dev-server   # throwaway server for client development
make dev-cert     # self-signed TLS cert for local client development
make test         # run the test suite
make migrate-up   # apply pending migrations
make lint         # run golangci-lint
```

Most tests run the whole server on PostgreSQL (`internal/testkit`). They apply the real migrations to a scratch schema and run **only when `DATABASE_URL` is set** — against the Compose Postgres locally, and against a service container in CI. Without it they skip, so `make test` works with no database running.

### Client development against a local server

```bash
make dev-server   # http://localhost:8080, needs PostgreSQL binaries or DATABASE_URL
```

It starts a throwaway server with its own database, open registration, cheap proofs of work and high limits, and deletes everything when it ends. `REGISTRATION=invite make dev-server` starts it in another mode. For a phone or an emulator, `adb reverse tcp:8080 tcp:8080` makes it `http://localhost:8080` there too. All clients of one test have to use the same name, because an account belongs to it.

`make dev-cert` creates a self-signed certificate for `localhost`, `127.0.0.1` and `10.0.2.2` to try the real TLS path:

```bash
TLS_CERT_FILE=deploy/dev-certs/dev-cert.pem TLS_KEY_FILE=deploy/dev-certs/dev-key.pem make run
```

The development server accepts push endpoints on plain HTTP and local addresses, so a local distributor such as [ntfy](https://ntfy.sh) works (`docker run --rm -p 8088:80 binwiederhier/ntfy serve`). Elsewhere that needs `PUSH_ALLOW_INSECURE_DEV=true`, with which the server starts only on a loopback address.

## Project layout

```
cmd/
  server/           home server and the operator's commands
  trust/            trust service of federation (v1, not deployed)
internal/
  home/             puts the parts below together
  httpapi/          routes and handlers of /v2
  wire/             JSON types and error codes
  reqauth/          request signatures and nonces
  registry/         accounts, device lists, prekeys, tokens, restore, reset
  mailbox/          message queues, delivery tokens, first-contact limits
  live/             WebSockets of unlocked devices
  wake/             wake sockets and reminders for locked ones
  webpush/          Web Push encryption and the rules for endpoints
  blobs/            attachments
  linkbox/          mailboxes for linking a device
  quota/, ratelimit/ allowances per account and per address
  db/               PostgreSQL
  settings/         configuration from the environment
  admincmd/         "quietly-server admin"
  testkit/          scratch database and a client that signs like the app
  federation/, trust/ federation of protocol v1
  transport/tlsconfig/ TLS 1.3
migrations/         SQL schema migrations
```

`internal/` holds anything that isn't meant to be imported outside this module. Handlers stay thin — parsing and responses only; business logic lives in the domain packages.

## Configuration

The server is configured entirely through environment variables. See `.env.example` for the full list. The essentials:

| Variable | Description | Default |
|---|---|---|
| `SERVER_ADDR` | listen address, `HOST:PORT` | — |
| `SERVER_HOSTS` | names clients use for this server, comma-separated; part of every request signature | — |
| `ATTACHMENT_DIR` | directory for encrypted attachments; one server process per directory | — |
| `JOURNAL_FILE` | file for accepted changes of accounts, applied after a restored backup; best on another disk than the database; `off` for none | — |
| `JOURNAL_KEEP_DAYS` | how long its entries are kept; longer than the age of any backup in use | `90` |
| `ATTACHMENT_TOTAL_MB` | room for all attachments together; above it uploads get `storage_full` | `20480` |
| `ATTACHMENT_TTL_DAYS` | how long an attachment is kept; longer than `MESSAGE_TTL_DAYS` | `45` |
| `DATABASE_URL` | Postgres connection string | — |
| `MESSAGE_TTL_DAYS` | offline message expiry | `30` |
| `LOG_LEVEL` | `debug`/`info`/`warn`/`error` | `info` |
| `POW_DIFFICULTY` | proof of work of a registration in leading zero bits, 1 to 26 | `20` |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | terminate TLS 1.3 in-process (or leave unset behind a TLS proxy) | — |
| `BUNDLE_FETCH_PER_HOUR` | lookups of each kind (username, identity, prekeys) per address | `60` |
| `DELIVERY_JITTER_MS` | longest random delay before a message becomes visible | `0` |
| `REQUESTS_PER_MINUTE` | per-IP request limit for the HTTP surface | `120` |
| `USERNAME_HOLD_DAYS` | how long the username of a deleted account stays reserved | `30` |
| `TRUSTED_PROXIES` | IPs/CIDRs of reverse proxies whose `X-Forwarded-For` may key the per-IP limiter (empty: header always ignored — audit F-23) | empty |
| `PUSH_ALLOW_INSECURE_DEV` | local tests only: push endpoints on `http://` and private addresses; needs a loopback `SERVER_ADDR` | `false` |
| `WAKE_PING_INTERVAL_S` / `WAKE_IDLE_TIMEOUT_S` | the same for the wake socket of locked phones | `240` / `900` |
| `WS_PING_INTERVAL_S` / `WS_IDLE_TIMEOUT_S` | WebSocket keepalive / idle close | `30` / `90` |

**TLS.** Clients refuse plain HTTP. Either set `TLS_CERT_FILE`/`TLS_KEY_FILE` (TLS 1.3 only) or run the server behind a TLS terminator such as nginx.

**Reverse proxies.** If a proxy sits in front of the server, set `TRUSTED_PROXIES` to its address(es) so the per-IP rate limiter keys on the forwarded client rather than the proxy. The server ignores `X-Forwarded-For` from any peer not listed there, because an arbitrary client can set that header.

**Deployment privacy.** Anything in front of the server — a reverse proxy, load balancer, or container platform — logs source IPs and request times unless you configure it not to. The protocol minimizes what the server *needs* to know; your logging configuration decides what it *keeps*.

## API

**The specification is [`api/v2/PROTOCOL.md`](./api/v2/PROTOCOL.md)**, and [`api/v2/HTTP.md`](./api/v2/HTTP.md) has the JSON bodies. `api/v1/PROTOCOL.md` describes the previous version; v2 refers to some of its chapters, and nothing in the server speaks it any more.

Devices sign their requests. There is no password and no session token. What is not signed is that way on purpose: a signature on a submitted message, an upload or a first lookup would tell the server who talks to whom. Those calls need a token from the recipient, a proof of work, or are limited per address.

## Security

[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) names the adversaries and what each of them can do. [`docs/OPERATING.md`](docs/OPERATING.md) is for whoever runs a server.

## Roadmap

- [x] Accounts, devices, messages, attachments, wake, invites on protocol v2
- [ ] Federation on protocol v2
- [ ] Groups
- [ ] Calls

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md). Issues and PRs are welcome, but given the security-sensitive nature of this project, please open an issue to discuss any change to the crypto-adjacent parts (auth, key storage, message envelopes) before sending a PR.

## License

AGPL-3.0 — see [LICENSE](./LICENSE).
