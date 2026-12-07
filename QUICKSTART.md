# Quick start

A local Airport server, a first account, a paired device, and a message
round-trip. Reference material for every step is in the [docs index](docs/README.md).

## Prerequisites

| Tool | Needed for |
| --- | --- |
| Rust 1.89+ (`rustup`) | building and running the server and the reference device |
| `git`, `curl` | fetching the repository, calling the HTTP API |
| `jq` | extracting `accessToken` and the pairing `code` from JSON responses |
| `openssl` | generating the JWT secret (and a throwaway password below) |
| Node 20+ and npm | the TypeScript SDK step only; Node 22+ is recommended, Node 20-21 needs a `WebSocket` implementation |
| Docker | the container path at the end, optional |

The commands below assume a shell on macOS or Linux. `sed -i.bak` is used
throughout because it is portable to both GNU and BSD `sed`; it leaves a `.bak`
file you can delete.

## 1. Clone and write a secret

```bash
git clone https://github.com/ekravo/ekravo-airport.git
cd ekravo-airport
cp .env.example .env
sed -i.bak "s|^AIRPORT_JWT_SECRET=.*|AIRPORT_JWT_SECRET=$(openssl rand -base64 48)|" .env
```

`AIRPORT_JWT_SECRET` is the only mandatory setting: at least 32 characters, and
it must not be the development secret published in this repository.

## 2. Pin the bind address

The compiled default is `127.0.0.1:8787`, so a plaintext instance is not
reachable from the network. Write it explicitly so a container image or a copied
example cannot surprise you. The `.env` loader applies the first declaration of a
key, so delete any existing line instead of appending a second one:

```bash
cp .env .env.bak
grep -vE '^(# *)?AIRPORT_BIND_ADDR=' .env.bak > .env
printf 'AIRPORT_BIND_ADDR=127.0.0.1:8787\n' >> .env
grep -n '^AIRPORT_BIND_ADDR=' .env
```

This works whether the example ships the key commented out, uncommented, or not
at all. The last command prints the single resulting line, which must read
`AIRPORT_BIND_ADDR=127.0.0.1:8787`; if it prints nothing, the edit did not apply.

Put a firewall and a TLS proxy in front of anything that is not loopback. A
plaintext bind on a non-loopback address logs a warning at startup.

## 3. Start the server

```bash
cargo run -p airport-server
```

The server reads `.env` from the working directory (or `AIRPORT_ENV_FILE`), and
real environment variables win over the file. In another shell:

```bash
curl -s http://127.0.0.1:8787/healthz
```

## 4. Create the first account

This works even when registration is closed, so a fresh instance is never locked
out. `register` answers the same generic `202` whether or not the address was
free (it is not an enumeration oracle), so the session comes from `login`:

```bash
curl -s http://127.0.0.1:8787/api/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"correct horse battery","displayName":"You"}'

TOKEN=$(curl -s http://127.0.0.1:8787/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"correct horse battery"}' \
  | jq -r .accessToken)
```

Use a real password. The string above is a placeholder.

## 5. Pair this computer

A pairing code is a single-use code that binds a device to your account. Mint
one, then hand it to the reference client:

```bash
CODE=$(curl -s http://127.0.0.1:8787/api/v1/devices/pairing \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"name":"Laptop"}' \
  | jq -r .code)

cargo run -p airport-device -- pair --code "$CODE" --name "Laptop"
cargo run -p airport-device -- run
```

`airport-device run` keeps one outbound WebSocket open and answers `echo` with
`echo.reply` on the connection that asked. Leave it running.

## 6. Send it a message

In a third shell, build the TypeScript SDK and run the example:

```bash
(cd packages/sdk && npm ci && npm run build)

AIRPORT_EMAIL=you@example.com \
AIRPORT_PASSWORD='correct horse battery' \
node examples/node-echo.mjs
```

The example explains itself in [`examples/README.md`](examples/README.md).

## Docker

The same server, in the image. Compose sets the bind address and the database
path for you:

```bash
cp .env.example .env                      # set AIRPORT_JWT_SECRET
docker compose -p airport up -d --build
docker inspect --format '{{.State.Health.Status}}' airport-airport-1
```

Or without Compose:

```bash
docker build -t ekravo-airport:0.1.0 .
docker run -d --name airport \
  --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -v airport-data:/var/lib/airport \
  -e AIRPORT_DATABASE_URL=sqlite:///var/lib/airport/airport.db \
  --env-file .env \
  ekravo-airport:0.1.0
```

- The container runs as an unprivileged user.
- SQLite lives in the `airport-data` volume, so paired devices and queued
  messages survive `docker restart`. The `-e AIRPORT_DATABASE_URL` line above
  overrides the relative path in `.env.example`, which would otherwise depend on
  the image's working directory.
- `docker-compose.yml` drops all capabilities, mounts the root filesystem
  read-only, and publishes on `127.0.0.1` only. Change the mapping to
  `"8787:8787"` once the plaintext port is safe to expose.

Two ports are worth keeping straight: `8787` is the port the server listens on
inside the container, and the TLS stack in `docker-compose.tls.yml` maps `8443`
to it on the host.

Airport can terminate TLS itself; the CA, certificate, env file, and
`docker-compose.tls.yml` stack are documented in
[Self-hosting → Docker with in-process TLS](docs/self-hosting.md#run-the-container-with-in-process-tls).

## It works if...

- `curl -s http://127.0.0.1:8787/healthz` returns a status payload.
- `POST /api/v1/auth/register` returned `{"status":"accepted"}` and
  `POST /api/v1/auth/login` returned an `accessToken`, so `$TOKEN` is not empty
  or `null`.
- `airport-device pair` printed `Paired as Laptop (dev_...)`.
- `airport-device run` stays connected and logs the incoming `echo` request.
- `node examples/node-echo.mjs` prints the `echo.reply` it received back.

If the SDK step fails on Node 20 or 21 with a missing global `WebSocket`, pass
an implementation — see [`packages/sdk/README.md`](packages/sdk/README.md).

## Next

- [HTTP API](docs/api.md): every endpoint, request and response shape.
- [Protocol](docs/protocol.md): frames, acknowledgements, delivery semantics.
- [Integration](docs/integration.md): adopting Airport from an application.
- [Self-hosting](docs/self-hosting.md): Docker, systemd, TLS, backups, upgrades.
