# Examples

Two runnable paths: a curl walkthrough that pairs the reference device client,
and a Node script (`examples/node-echo.mjs`) that sends to it through the SDK.

## Prerequisites

- Rust 1.89 or newer, for `cargo run -p airport-server` and
  `cargo run -p airport-device`.
- Node 22 or newer for `examples/node-echo.mjs` — it uses the global
  `WebSocket`. See [SDK → Compatibility](../packages/sdk/README.md#compatibility).
- `curl`, `jq`, and `openssl` on `PATH`.

## 1. Start the server

```bash
cp .env.example .env
# Set AIRPORT_JWT_SECRET in .env (at least 32 characters) before starting:
#   openssl rand -base64 48
cargo run -p airport-server
```

The example ships `AIRPORT_BIND_ADDR` commented out, so the compiled default
`127.0.0.1:8787` applies. Uncomment it only to choose a public bind, and only
behind a TLS proxy or with in-process TLS. The server logs the address it binds.

## 2. Create an account and a pairing code

In another terminal:

```bash
export AIRPORT_URL=http://127.0.0.1:8787

TOKEN=$(curl -s "$AIRPORT_URL/api/v1/auth/register" \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"correct horse battery","displayName":"You"}' \
  > /dev/null && curl -s "$AIRPORT_URL/api/v1/auth/login" \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"correct horse battery"}' \
  | jq -r .accessToken)

CODE=$(curl -s "$AIRPORT_URL/api/v1/devices/pairing" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"name":"Laptop"}' | jq -r .code)
```

`accessToken` and `code` are both top-level fields of their responses.
`airport_pair_…` codes are single-use and expire; the device credential they
produce is shown once and stored hashed at rest.

## 3. Pair and run the reference device

```bash
cargo run -p airport-device -- pair --code "$CODE" --name "Laptop"
cargo run -p airport-device -- run
```

Expected: `Paired as Laptop (dev_…).` followed by `Start the tunnel with
airport-device run.` The `run` command then prints:

```text
Connecting to http://127.0.0.1:8787 as Laptop…
Connected.
Registered as dev_… (heartbeat 25000 ms).
```

## 4. Send a message from Node

```bash
(cd packages/sdk && npm ci && npm run build)

AIRPORT_URL=http://127.0.0.1:8787 \
AIRPORT_EMAIL=you@example.com \
AIRPORT_PASSWORD='correct horse battery' \
node examples/node-echo.mjs
```

Expected:

```text
Using Laptop (dev_…), online
Connected as open.
Reply: { text: 'hello from the browser SDK' } (encrypted)
```

The device answers every message with `echo.reply`, echoing the payload back to
the connection that sent it, and prints `<- echo (N bytes)` for each one. When
the incoming message advertises a public key the reply is end-to-end encrypted;
`node-echo.mjs` sends `event: "echo"` with `encryptWith: device.publicKey`, so
that is the default outcome.

## Browser

The SDK is a plain ES module with no bundler requirement. After `npm run build`
in `packages/sdk`, serve the repository root (for example
`python3 -m http.server`) and load a module. The import path below only resolves
while the repository root is the web root; with a bundler, import
`@ekravo/airport-sdk` instead.

```html
<script type="module">
  import { AirportClient } from "/packages/sdk/dist/index.js";

  const airport = new AirportClient({ baseUrl: "http://127.0.0.1:8787" });
  await airport.login("you@example.com", "correct horse battery");

  const devices = await airport.listDevices();
  const device = devices.find((candidate) => candidate.online);
  if (!device) throw new Error("pair a device first");

  const connection = airport.connect();
  connection.on("error", (error) => console.error(error.code, error.message));
  connection.on("message", (message) => console.log(message.event, message.data));
  await connection.ready;

  const reply = await connection.request({
    to: { kind: "device", id: device.id },
    event: "echo",
    data: { text: "hello from the browser" },
    encryptWith: device.publicKey,
    timeoutMs: 20_000,
  });
  console.log(reply.data);
  connection.close();
</script>
```

A page can create pairing codes and talk to already-paired devices, but it
cannot *be* the paired device: the credential has to live on the device. The
page's origin must also be listed in the server's `AIRPORT_TRUSTED_ORIGINS` for
cross-origin requests to pass CORS. See
[SDK → Sharing and grants](../packages/sdk/README.md#sharing-and-grants) for the
device-side entry point (`pairDevice()`).
