# Gateway G3

The `gate` workload terminates TLS on its own LAN address and forwards HTTP/1.1 to
internal workloads. It runs as `svc:gate`, with a second, principal-bound internal
interface. Neither network endpoint grants control of netd. `ps` shows its LAN address;
point the cluster's DNS names at that address.

G3 supplies routing and transport. Passkey sign-in, the admin relying-party flow, and
authenticated application sessions are G4/G5. Until those steps land, webd retains its
existing address, TLS, passkey ceremonies, setup/unlock handling, and ACME renewal thread.
The implementation of TLS, HTTP/WebSockets, certificates, ACME, JSON and entropy now lives
in `crates/prism-web`, shared by both services. ACME requests and CSRs include the base
name and its wildcard. Imported certificates must cover both too. An existing base-only
certificate must be reissued before the gateway can serve TLS.

## Adding a site

Give the backend a service manifest with:

```toml
[program]
name = "myproject"
kind = "service"
singleton = true
network = "internal"
accept = ["gate"]
```

Then start it and create a route at the console:

```text
run myproject
route add myproject --to workload:myproject:8080 --auth public --expose internet
route list
route remove myproject
```

`route` is checked by authd as an administrator operation, and audited with the whole
request. authd writes machine-owned records tagged `route backup` (not `gate`: a service
may write what carries its own name); the gateway ignores user-created lookalikes. It
reloads within five seconds and resolves the workload's current address for each request.
Only internal `100.64.0.0/16` workload destinations are supported in G3. A back end that is
missing or not running answers 503; one that has not accepted the connection after ten
seconds (an interface whose `accept` leaves out the gate drops it silently) 504, as does
one that never starts its answer within the idle deadline. Route syntax errors or
conflicting origins disable the route table rather than leave an old authorization policy
active.

Routes are replicated like every `backup` record: casd keeps a copy on another node and
never deletes it with its original. The gate and `route` read originals, and a copy only
while its original's node is out of reach (`prism_store::Cluster::records`), so a removed
route stays removed. `route remove` deletes the copies too; a route whose node is out of
reach cannot be removed until that node is back (its copy would return with it).

The default is `auth = prism`, `expose = lan`. **Every non-public route returns 503 until
authentication is implemented**; an empty allow-list never makes it public. `auth` and
`admin` hosts are reserved for G4. External/node targets, app-owned sessions, manifest
route creation, provider lists, and the `.local` naming scheme are later work.

For paths within one application:

```text
route add myproject --to workload:myproject-api:8080 --app myproject --path /api --auth public
```

Matching uses the longest path prefix on segment boundaries: `/api` matches `/api/x`,
not `/apix`. `--strip yes` removes the matched prefix. Two different applications cannot
share a hostname unless each route explicitly names the other application with `--trust`.
Duplicate host/path pairs are rejected. Changing a route means removing and adding it;
use the same `--path` with `remove` for a non-root route.

## Backend verification

netd enforces `accept = ["gate"]`. Native backends can additionally query `net::TCP_PEER`.
Each request carries an ES256 `X-Prism-Assertion` with issuer, audience, method, URL,
issue/expiry times and a random ID. G3 asserts `provider = public` and an empty subject:
it never claims an authenticated identity. When stripping a path prefix, the assertion's
URL is the rewritten URL actually delivered to the backend.

Use `prism_web::assertion::VerifierCache` with a pinned verification key, expected issuer,
audience, method and URL. It checks signatures, timestamps, request bindings and replay
(up to 32768 live tokens, about 500 requests a second; past that it fails closed).
The key is published at `https://auth.<base>/.well-known/jwks.json` and in a public
`gate-signing-public` record. When obtaining it from the store, require its owner to be
the attested gateway principal; an arbitrary record with that tag is not a trust anchor.
Accept a signature from any such record (the diagnostic back end tries each): a record of
an older key can stay on a node that was away until the gate sees it and deletes it.
The private key is a gate-owned, encrypted, replicated record. It survives restarts, and
while its node is away the gate signs with casd's copy of it rather than a new key.

Client-supplied `Forwarded`, `X-Forwarded-*` and `X-Prism-*` headers are removed. Gateway
session cookies are removed on requests, and backends cannot set reserved gateway cookies.
The gateway supplies the observed source, HTTPS scheme and matched host. TLS SNI must
match HTTP Host. Unknown hosts do not get an open redirect through port 80.

## Bounds and current limits

- 32 client connections, at most 8 from one source; 16 KiB headers; ten-second header
  deadline; sixty-second idle deadline; bounded streaming buffers with backpressure.
- Content-Length and chunked bodies, keep-alive on the client connection, disposable
  backend connections, and bidirectional WebSocket upgrades. Ambiguous/duplicate framing
  is rejected. Chunk extensions/trailers are rejected in this first parser rather than
  interpreted inconsistently with backend applications.
- Request paths are normalized before matching and forwarding: escapes of unreserved
  characters are decoded (`/%61pi` is `/api` to the gate and the back end alike), other
  escapes pass upper-cased (`%20`, UTF-8). An encoded `/`, `\` or NUL, a malformed escape
  and dot segments answer 400, since a back end that decoded them would see a path other
  than the one the route matched.
- HTTP/1.0 back ends are relayed as HTTP/1.1. Upgrades other than WebSocket (`h2c`,
  Apache's `Upgrade: h2,h2c` on ordinary responses) are declined, not refused.
- LAN routes currently use the direct connection's private IPv4 address. Tunnel ingress
  classification is not implemented; do not use a LAN-origin tunnel to expose this stage.
- Dual-interface workloads restart on failure; live migration is rejected until both
  network states can be transferred. procd releases both interfaces when the process exits.
- Service principals can mark their own files `backup`; other machine-only tags remain
  restricted. This allows the gateway's key to be replicated without machine authority.

## Validation

```text
cargo test -p prism-web --lib
cargo xtask clippy
cargo xtask build
python tools/test_gateway.py
```

The acceptance test uses an isolated QEMU disk snapshot, the local cluster CA, and two
explicitly started diagnostic workloads (`gate-one`, `gate-two`). They verify request
assertions before serving responses. It exercises host routing, path isolation and
stripping, trusted wildcard TLS, streaming uploads/downloads, chunked responses,
keep-alive, WebSocket frames, header forgery, SNI mismatch, framing ambiguity, escaped
paths, protected route refusal, HTTP redirects, direct-LAN refusal, a stopped back end,
signing-key persistence, and route removal. It runs one node: route copies need two
(removal and re-adding with a copy on the other node were checked by hand in a two-node
QEMU). Logs go to `out/g3-acceptance.log`, `out/g3-serial.log` and `out/g3-qemu.log`.
It does not flash or publish to the Proxmox VMs.
