# Joining the cluster from anywhere: node certificates and WireGuard

Status: proposal, revision 1, 2026-11-03. Nothing here is implemented. Written against the
V6 specification (Section 3.5, "Fabric encryption"), the one-machine, CasFS and user-access
proposals, and the code as of commit 3455490.

## 1. The goal

Josh: *a way, from the CLI and from the web interface, to configure and join a WireGuard
network, so nodes on another subnet or across the internet can join. Each node has its own
key, and that key is signed by the cluster key: joining needs both the WireGuard network and
the cluster's signature.*

## 2. What we have today

- `fabricd` finds peers by broadcasting `HELLO` to 255.255.255.255:7700 every 250 ms and
  records each peer by the datagram's source address. Routers do not forward a limited
  broadcast, so a node on another subnet is never discovered.
- Admission is one symmetric secret, the pool key file the Proxmox hosts give every VM
  through fw_cfg (`opt/prism/pool-key`). It does three jobs at once: it seals every fabric
  datagram (`seal.rs`), it derives the CasFS content key (identical content gives identical
  ciphertext on every node), and it unlocks the store at boot.
- Timeouts assume a LAN: a peer is gone after 1500 ms without a `HELLO`, and proxied
  requests time out after 1000 ms.
- Nodes have no identity of their own. Any holder of the key file can be any node, and a
  node can't be removed except by changing the key on every machine (and re-encrypting
  every store).
- The user-access proposal (Section 3.9, step U5) already plans per-node Ed25519 keys, with
  an admin trusting each node once (`nodes trust`). This proposal replaces that manual trust
  step with certificates signed by the cluster key.

## 3. Is the key hierarchy secure?

Yes, with four conditions. Without them the certificates look like protection but don't
provide any.

1. **The cluster signing key must not live on the nodes.** If every node holds the private
   key that signs node certificates, any one compromised node can mint new members, and the
   hierarchy is worth no more than today's shared file. Nodes hold only the root *public*
   key. The private key stays with the operator (Section 5).
2. **Fabric traffic must be authenticated by node keys, not by a shared key.** If fabricd
   still accepted anything sealed with one shared symmetric key, a holder of that key could
   impersonate any node, and revoking a certificate would change nothing. Every fabric
   session is keyed by the two nodes' own keys and checked against their certificates
   (Section 6).
3. **The shared data secret is separate and is delivered after admission.** CasFS needs a
   secret common to all nodes (cross-node dedup, reading replicas), so a shared key remains,
   but only for data. A node receives it from a member, sealed to its own key, once its
   certificate checks out. It isn't needed to join and it doesn't authenticate anything.
4. **Certificates expire and can be revoked.** A root-signed revocation list replicates
   through the store. Members drop a revoked node's fabric sessions and WireGuard peer.

What the design still can't do, stated plainly: a member that is compromised has had the
data secret and has read whatever it stored or replicated. Revocation stops it from going
any further, but it can't take back what the member has already seen. Rotating the data
secret means re-encrypting every store (later work, Section 12). Losing the root private key
means losing the cluster's identity, so the operator keeps a backup copy.

Threats and outcomes:

| Attacker has | Outcome |
| :--- | :--- |
| A WireGuard key only (external network, Section 7.2) | Reaches UDP 7700 but has no certificate: every fabric handshake is refused |
| A stolen node key + certificate | Is that node until it is revoked or its certificate expires; can't mint other nodes |
| A copied join request | Nothing: it is public data, signed by the requester's own key |
| A tampered join bundle | Caught by the fingerprint check both sides display (Section 5.2) |
| The root private key | Full compromise: keep it offline and passphrase-encrypted |
| Disk of a powered-off node | Node identity yes (Section 8); store contents no, unless the data secret was kept on the disk (it is not, by default) |

## 4. Two gates, as asked

A node joins only when **both** of these hold:

- **Network:** it can reach members, either on the same LAN (broadcast discovery, as
  today) or over WireGuard (another subnet, NAT, the internet).
- **Cluster:** it holds a certificate for its own key, signed by the root key, that isn't
  expired or revoked.

The two gates are fully independent when the WireGuard network is managed outside PrismOS
(a hub on a router or a Proxmox host). That network's admin and the cluster's root-key
holder can be different people. In managed mode (Section 7.1) PrismOS builds the WireGuard
peer list from the certificates for convenience, so one admission opens both gates.

## 5. Keys and certificates

### 5.1 Formats

```text
root key        Ed25519, made once by `cargo xtask cluster init` (or in the browser),
                stored passphrase-encrypted (scrypt + ChaCha20-Poly1305) as cluster-root.key
node identity   Ed25519 signing key + X25519 WireGuard/fabric key, made by the node on
                first boot (Section 8)
certificate     "PRSC" v1 | serial u64 | node id u64 | name lstr | ed25519 pub [32] |
                x25519 pub [32] | overlay ipv4 u32 | roles u8 | not_before u64 |
                not_after u64 (wall ms, kernel RTC) | issuer key id [8] | signature [64]
revocation list "PRSR" v1 | sequence u64 | serials... | signature by the root
data secret     today's 32-byte pool secret, sent sealed to a node's X25519 key
```

A fixed binary format rather than X.509: no parser to harden, and it fits in one fabric
datagram. `roles` reserves a bit for an *admitter*, an intermediate certificate that may
sign node certificates (decision 1). Everything uses crates already in Cargo.lock
(`ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `blake3`), plus `blake2` for
WireGuard. The node id in the certificate is the fabric id, which ends today's "id is
whatever the node says it is".

### 5.2 Joining, step by step

1. **Request.** On the new node, `cluster request` (or Cluster → Join in the web interface)
   prints a join request: node id, proposed name, both public keys, signed by the node's own
   Ed25519 key. It also prints a short fingerprint (eight words).
2. **Admit.** The operator signs the request. On the CLI: `cargo xtask cluster admit
   <request>` on the operator's machine, or `cluster admit <request>` on a member after
   `cluster key load` (the key is held in that console session's memory and dropped at
   logout). In the web interface: Cluster → Admit. The operator picks the root key file, and
   the wasm module signs **inside the browser**, so the root private key never reaches a
   node. The signer assigns an overlay address and returns a join bundle: the certificate,
   the root public key, the current revocation list, and the endpoints and WireGuard keys of
   reachable members. Admitting also publishes the certificate to the cluster (a store node
   tagged `node-cert backup`), so members expect the newcomer.
3. **Join.** On the new node, `cluster join <bundle>` (or paste it into the Join pane). Both
   sides display the fingerprint and the operator compares them. The node pins the root
   public key, configures WireGuard if the bundle carries peers, and starts fabric
   handshakes.
4. **Unlock.** The first member to finish a handshake sends the data secret, sealed to the
   newcomer's X25519 key (ephemeral X25519, ChaCha20-Poly1305). casd unlocks. The node then
   shows up in `nodes` and takes part in placement.

The request and the bundle are text (base64), so they can travel any way: paste, a file, a
QR code later. A later improvement is an *invite* (decision 5): a single-use token signed
by an admitter that lets the newcomer request its certificate online, so only one paste is
needed.

### 5.3 Revocation and expiry

`cluster revoke <node|serial>` (root or admitter) appends to the revocation list and
publishes it. A member that sees a higher sequence number tears down that node's fabric
session and WireGuard peer within one `HELLO` period. Certificates last one year by default
(decision 4). `cluster status` and the Members pane warn 30 days before expiry, and renewal
is a new request with the same keys.

## 6. Authenticated fabric (replaces `seal.rs`)

fabricd runs a Noise IK handshake per pair of nodes. Each side's static key is its X25519
node key, and the handshake carries the certificate. The result is a pair of session keys
with forward secrecy (today's seal has none). Datagrams keep the current framing (`PRSE`,
counter, 64-packet replay window), but each session has its own keys, so anyone without a
valid certificate can't read or inject traffic. Sessions re-key every two minutes or 2^32
datagrams.

`HELLO` changes:

- On the LAN, it is still broadcast, but only as a signed **beacon** (node id, certificate
  serial, address) that starts a handshake. Nothing else is sent in the clear.
- To members known from their certificates (overlay addresses, WireGuard peers), fabricd
  sends `HELLO` as unicast inside the session. Discovery no longer depends on broadcast.
- Timers depend on the link class, set from the measured RTT. LAN keeps 250 ms `HELLO`,
  1.5 s gone and 1 s requests. On a WAN link it is `HELLO` every second, gone after
  `max(5 s, 8 x RTT)`, and request timeouts of `4 x RTT + 500 ms`.

The Noise IK code (handshake, key schedule, replay window) goes in a shared crate,
`prism-noise`. netd's WireGuard (Noise_IKpsk2 with BLAKE2s) is the same construction with
different primitives and prologue, so it reuses the same crate.

## 7. WireGuard in netd

A native `wg0` interface in netd: a smoltcp interface with `Medium::Ip`, whose packets are
encrypted per WireGuard (handshake initiation/response, transport data, keepalive, endpoint
roaming) and carried as UDP on the substrate network. The cookie reply (under-load DoS
protection) comes in a later step. netd also needs a small route table for the node network
(the overlay prefix goes to `wg0`, everything else to the substrate), because today the
interface is chosen by the caller's badge, not by destination.

Configuration is a local store node, `/etc/net/wg0` (not replicated, not `backup`): listen
port, overlay address/prefix, and peers (public key, endpoint, allowed IPs, optional PSK,
keepalive). The WireGuard private key is the node's X25519 identity key, so the certificate
already names its WireGuard key.

### 7.1 Managed mesh (default)

Members derive their WireGuard peers from the published certificates. Each certificate
carries the public key and overlay address, and the endpoint comes from the bundle or from
roaming. Admitting a node is then the only step. At least one member needs a reachable UDP
port (port forward or public IP). Two members both behind NAT reach each other through a
member that is reachable (it relays at the IP level through its allowed IPs). Direct hole
punching between NATs is out of scope.

### 7.2 External network

PrismOS joins a WireGuard network someone else runs (a hub on a router, a Proxmox host, an
existing site-to-site VPN). The operator gives the interface address and the hub peer, and
can import a wg-quick file. fabricd treats every certificate-holding node it can reach
through `wg0` as a member, with authentication as in Section 6. Non-PrismOS hosts on that
network can reach port 7700 but are refused at the handshake.

### 7.3 Double encryption

Over WireGuard, fabric datagrams are encrypted twice. That is acceptable at first: fabric
control traffic is small, and bulk transfers (store sync, moves) go through the same
software ChaCha either way. A later optimisation is to skip the inner seal on a `wg0` link
whose WireGuard peer key equals the certificate's X25519 key (managed mode only).

## 8. Node identity and the data secret at boot

- The node generates its identity keys on first boot (rdrand + rdtsc jitter, as webd's
  `entropy.rs` does) and stores them in a small file on the ESP via pkgd, which already has
  an ESP capability. The store can't hold them: casd stays locked until the data secret
  arrives. Reflashing keeps the ESP file (deploy rewrites the kernel slot, not this file),
  `--format` doesn't touch it, and `cluster reset` deletes it.
- **Network unlock** is the default at boot. Once fabric sessions are up, a member sends
  the data secret, sealed to this node, and casd unlocks. The disk alone then holds no data
  key: a stolen powered-off disk exposes the node's identity (revoke it) but not the store.
- **Fallbacks:** the fw_cfg file keeps working, so VMs and the first node of a cluster boot
  unattended, and `store unlock` at the console keeps working. A node that can reach no
  member and has no fw_cfg file waits locked, as it does today without a key.

## 9. CLI

```text
cluster status                    root fingerprint, my cert (serial, expiry), members, sessions
cluster request [name]            print a join request + fingerprint
cluster join <bundle|path>        install cert, root, revocation list, WireGuard peers
cluster key load                  load the root/admitter key into this console session
cluster admit <request> [--addr]  sign a request (needs a loaded key), publish the cert
cluster revoke <node|serial>      revoke and publish
cluster members                   certs: name, serial, overlay addr, expiry, last seen
cluster reset                     forget identity and membership (asks to confirm)

wg show                           interface, peers, last handshake, rx/tx, endpoint
wg addr <cidr>                    overlay address
wg port <n>                       listen port (default 51820)
wg peer add <pub> [endpoint host:port] [allowed <cidrs>] [psk <b64>] [keepalive <s>]
wg peer rm <pub>
wg import <path>                  wg-quick [Interface]/[Peer] file from the store
wg up | wg down
wg mode managed | external

cargo xtask cluster init | admit <request> | revoke <serial> | show
```

## 10. Web interface

- **Network → WireGuard:** interface card (public key with copy and QR, address, port,
  mode), a peer table (endpoint, allowed IPs, last handshake, bytes, add/edit/remove),
  import of a wg-quick file.
- **Cluster → Members:** certificates, expiry warnings, sessions (LAN/WAN, RTT), revoke.
- **Cluster → Join:** shown on an unjoined node: generate the request with its fingerprint,
  paste the bundle, then show progress (WireGuard handshake, fabric session, store
  unlocked).
- **Cluster → Admit:** paste a request, choose the root key file, enter the passphrase.
  `ed25519-dalek` runs in the wasm module and signs in the browser. The pane shows the
  fingerprint and pushes the certificate to the cluster through webd.

The ui crate imports one new function, `js_random`, for `getrandom`'s custom backend.
Changes to WireGuard and membership are admin-only. Until user-access U1 lands, the
existing web token counts as admin.

## 11. Placement across sites

Nodes behind different gateways are different **sites**. The site is derived from the
substrate subnet and gateway, and a manifest or node setting can override it.

- A workload with a LAN network of its own (W2: DHCP, GARP, the same IP after a move)
  can't move to another site, because its address doesn't exist there. Placement and the
  mover keep it in its own site.
- Moves across sites are allowed for workloads with only outbound networking. `move_gain`
  adds the WAN transfer time to the pause cost.
- Opt-in backups prefer a node in another site.
- The leader: across a WAN, a partition can elect two leaders and run a singleton twice.
  Until consensus lands (one-machine decision: beyond three nodes), a node starts
  singletons only while it sees a majority of the certified members. A two-node cluster
  split by the WAN then keeps singletons running only on the side that has the lower id.

## 12. Plan

| Step | Work | Where | Done when |
| :--- | :--- | :--- | :--- |
| K1 | `prism-cluster` crate: cert/request/bundle/revocation formats, sign/verify, sealed box; `prism-noise` (Noise IK + replay window); host tests; `cargo xtask cluster init/admit/revoke/show` | crates, xtask | `cargo test` signs, verifies, rejects tampered and expired certificates |
| K2 | Node identity on the ESP; authenticated fabric replaces `seal.rs`; signed LAN beacon; certs and revocation list as store nodes; network unlock with fw_cfg fallback; `cluster` command; migrate VMs 124/126 | `fabricd`, `pkgd`, `init`, `casd`, commands | Both VMs rejoin with certificates; a revoked node is cut off within 1 s; a node without a certificate is refused |
| K3 | WireGuard `wg0` in netd, route table, `wg` command, managed and external modes, unicast `HELLO`, WAN timers | `netd`, `fabricd`, commands | A QEMU node on this PC behind slirp NAT (outbound UDP only) joins piper's endpoint and shows in `nodes` |
| K4 | Web panes: WireGuard, Members, Join, Admit with signing in the browser | `ui`, `webd` | Admit a node end to end from the browser without the root key reaching a node |
| K5 | Sites in placement, the move constraint, the majority rule for singletons, cross-site backups | `procd` | nginx stays in its site; an `llm` run can be placed at the other site |
| Later | Invites, admitter intermediates, cookie replies, skipping the inner seal on WireGuard links, data-secret rotation, NAT hole punching | | |

Test harness for K3: the existing two-VM setup is one site. A local QEMU with `-netdev
user` (slirp) is a realistic node behind NAT on another subnet, and it needs no extra
hardware. A port forward is only needed if the reachable member is to sit behind NAT too.

## 13. Decisions needed

1. **Root key custody:** an operator file, used by `cargo xtask` and by signing in the
   browser (proposed), or a passphrase-encrypted key on an admin node. Optionally, admitter
   intermediates so a trusted node can admit without the root key.
2. **Who encrypts the fabric:** fabricd always does it with node keys, and WireGuard
   provides reachability only (proposed: it works on a plain LAN and over external
   networks), or fabric always runs inside WireGuard with no encryption of its own (one
   layer, but it ties membership to WireGuard even on a LAN).
3. **Data secret at boot:** network unlock with the fw_cfg file as a fallback (proposed), or
   the secret kept on each node's disk (unattended boot, but no protection at rest).
4. **Certificate lifetime:** one year plus a revocation list (proposed), or short-lived
   certificates that renew automatically (needs an online admitter).
5. **Join flow:** two pastes (request, then bundle) in K2-K4 (proposed), with single-use
   invites later, or invites from the start.
6. **Overlay range:** 10.250.0.0/16 by default (proposed; 100.64.0.0/10 collides with
   Tailscale), configurable at `cluster init`.
