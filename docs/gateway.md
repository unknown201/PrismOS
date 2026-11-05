# Gateway

The `gate` workload terminates TLS on its own LAN address and forwards HTTP/1.1 to
internal workloads. It runs as `svc:gate`, with a second, principal-bound internal
interface. Neither network endpoint grants control of netd. `ps` shows its LAN address;
point the cluster's DNS names at that address.

G4 adds `auth.<base>` for passkeys and `admin.<base>` for administration. Both names
point at the gate. The admin route is built in, LAN-only, and requires a cluster admin.
webd serves plain HTTP on its internal interface, admitting only the gate. It retains
machine authority to mint the signed-in person's capabilities; its network identity is
separately `svc:webd`. Normal webd no longer serves TLS or passkey ceremonies. The gate
renews ACME certificates and serves console-code protected configuration at
`https://auth.<base>/setup`. Before a certificate exists, LAN-only `/setup` on the gate
is available over HTTP. The boot-time setup server also provisions the first certificate.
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

The default is `auth = prism`, `expose = lan`. **Every non-public application route returns 503 until
G5**; an empty allow-list never makes it public. `auth` and
`admin` hosts are reserved for the built-in first-party origins. External/node targets, app-owned sessions, manifest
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
Only the built-in admin backend receives/sets `__Host-prism_admin` and `__Host-prism_flow`;
no backend receives or sets the signin cookie.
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

## Sign-in and administration (G4)

Open `https://admin.<base>/`. webd creates a two-minute flow and redirects to the signin
leaf with state and an S256 PKCE challenge. Passkey enrollment, login, addition and PRF
key-slot creation run on that leaf. An invite from `user invite alice` opens it directly.
After login, authd grants a single-use 60-second code for the exact registered admin
callback. webd redeems it with its verifier, creates the host-only admin cookie, and mints
the person's capabilities. The signin secret cannot authenticate to webd, nor vice versa.
All cookies use Secure, HttpOnly, Path=/, SameSite=Lax and the `__Host-` prefix.

webd checks netd's attested `svc:gate` peer and the pinned ES256 assertion, including
issuer, audience, method, URL, expiry and replay. POST/PUT/DELETE/PATCH and WebSocket
upgrades additionally require the exact admin Origin; absent Origin is refused.

Admin logout ends that child session. **Sign out everywhere** on the signin page ends
the parent and its children. `user kick alice` changes the account's persisted session
generation, revoking it on every node. webd rechecks HTTP requests, WebSockets and
transfers every ten seconds; account changes additionally depend on the five-second
authd account refresh. Codes and sessions stay at their issuer; another node's webd
forwards redemption and session checks there over the authenticated fabric. If that node
is unavailable, the session fails closed and the user must sign in again.

For domain clusters, old base-domain passkeys need a fresh invite and enrollment for
`auth.<base>`. Existing base-domain PRF slots are excluded from new unlock records.
S4 records now name the signin leaf and the gate's MAC/address; a locked node takes over
that LAN interface and accepts unlock PRF only over TLS on the signin origin. `.local`
origin helpers retain `<cluster>.local` for signin and use `<cluster>-admin.local` for
admin; certificate expansion and mDNS remain G7.

Build then run `python tools/test_gateway_login.py` for an isolated QEMU acceptance test.
It uses a software ES256 authenticator, validates the gate's local CA, and tests invite
enrollment, adding a passkey, PRF slot creation, admin WebSocket commands, state/code replay,
PKCE, redirect validation, client isolation, Origin enforcement, logout, WebSocket revocation
and direct LAN refusal. This is a one-node software-authenticator test; physical passkey
interaction, a locked-node reboot and cross-node redemption are not exercised by it.
No production VM is changed.

Signin is LAN-only in G4, with a 120-request/minute limit per source and authd's account
failure backoff. Pending flows/codes and stored sessions are bounded. Application sign-in
and internet-facing cluster-account policy remain G5.
