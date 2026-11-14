# VLANs and several networks per workload

Status: V1 to V4 on master; V5 for Frigate (its two manifests on `lan` + `cameras`) on branch
`frigate-cameras` (2026-11-13). Section 8 records what the code settled. Section 7: the camera
VLAN is 5 (the LAN is VLAN 2, untagged to the VM), Frigate takes its VLAN 5 address by DHCP,
piper delivers VLAN 5 tagged to VM 135; question 4 (`lan` open by default) stands as drafted.
Written against the V6 specification (Sections 4.2, 5.5 and 5.7), the one-machine proposal
(W2, workload networks), the gateway proposal (G2, the internal network), ADR-018 (one
`linuxd` per Linux program) and the code as of master on 2026-11-13.

## 1. The goal

Josh: *the OS supports VLAN tagging, and which network a child process or workload is on is
routed and configurable per workload.*

The case that drives it is Frigate. Its Reolink cameras and MQTT are on the main LAN
(10.20.25.0/24, untagged), its Amcrest cameras on the camera VLAN (10.20.125.0/24). Today
netd sends and receives only untagged frames and a manifest has one `network`, so Frigate
can reach the cameras only if the gateway routes between the two subnets, which is what the
camera VLAN exists to avoid.

What we want:

1. netd can put an interface on an 802.1Q VLAN: frames it sends carry the tag, frames
   it receives with that tag reach that interface and nothing else.
2. A workload can hold several networks at once (the LAN, a VLAN, the internal network),
   each with its own MAC and address, and its traffic leaves on the right one by
   destination.
3. A workload uses only networks it was granted. A VLAN is a security boundary, so a
   workload must not be able to choose a tag, see another VLAN's frames, or be bridged
   to another VLAN by netd.

## 2. Where we are

- netd drives one virtio-net NIC. It does not negotiate `VIRTIO_NET_F_CTRL_VLAN`, so the
  device hands it every frame, tagged or not; it treats them all as untagged. Receive
  buffers are 2048 bytes, so a tagged 1518-byte frame fits.
- A workload with `network = ...` gets one **virtual interface** (VIF) in netd: its own
  MAC, smoltcp stack and address. procd brings it up with `VIF_UP` (only procd, on netd's
  substrate endpoint, may) and hands the program an endpoint badged `BADGE_VIF + id`. The
  badge is the only thing that says which network a call is on.
- Native workloads may also hold an internal interface (`net-internal`, ARG7). A Linux
  program gets one netd endpoint in `EXEC`, and every socket of every task uses it.

## 3. The model

### 3.1 Networks are defined by the machine, attached by workloads

A **network** is a named L2 segment the machine's NICs can reach. `lan` always exists: the
untagged network the node itself is on. An admin defines the others:

```
net define cameras vlan 125
net networks                 # lists them: name, VLAN, who may use it
net undefine cameras
```

A definition is a store node `/etc/networks/<name>` (attributes `vlan=125`), owned by the
machine, backed up like `/etc/workloads`, so it is the same on every node. Only an admin can
write it. `internal` is reserved for the cluster's internal network (G2) and cannot be
defined.

### 3.2 Manifest syntax

The single-network form stays as it is (`network = "dhcp"` means the LAN). A workload with
several networks lists them as tables:

```toml
[program]
name = "frigate"
abi = "linux"

[[network]]
name = "lan"                          # Reolinks, MQTT; the default route
address = "dhcp"

[[network]]
name = "cameras"                      # the Amcrest VLAN
address = "static 10.20.125.50/24"   # no `via`: on-link only, never the default route

[[network]]
name = "internal"                     # the web interface, reached through the gate
listen = true
```

- `address` is `dhcp` or `static <ip>/<prefix> [via <gateway>]`, as today. `internal` takes
  no address (it comes from the principal) and uses the program's `accept = [...]`.
- `listen = true` marks the network a wildcard listener (`0.0.0.0`) is on. Default: the
  `internal` network if there is one, else the first. So a Frigate with an internal network
  serves port 5000 only to the gate and never on the LAN or the camera VLAN, which is what
  Section 4.2 of the spec asks for.
- `network = ...` and `[[network]]` together are an error, as is a name used twice.

### 3.3 Granting a network

Three things must all hold before procd brings up a VIF for a workload:

1. the network is defined (or is `lan` or `internal`);
2. the workload's manifest declares it;
3. its principal is allowed `use network:<name>`. `lan` is open by default (that is today's
   behaviour for `network = "dhcp"`); every defined network is **closed by default**:
   `policy allow use network:cameras to svc:frigate`.

procd checks this where it checks `use service:` today, on the node that spawns, with the
same audit line on refusal. A machine workload (`machine = true`, badge 0) skips the check
as it does for services. A program a person starts gets no networks of its own, unchanged.

### 3.4 netd: VLAN interfaces

- `VIF_UP` gains a VLAN id in its mode word (bits 16 to 27, `net::VIF_VLAN_SHIFT = 16`; 0 is
  untagged). An internal interface with a VLAN is refused.
- **Receive.** netd classifies every frame from the NIC: untagged (`0x8100` absent) goes
  where it goes today; a frame tagged `V` has its tag removed and goes only to the
  interfaces on VLAN `V` (by destination MAC, broadcasts to all of them); a frame whose VLAN
  no interface on this node is on is dropped; double-tagged frames (`0x88a8`, or a second
  `0x8100`) are dropped. The node's own stack only ever sees untagged frames, so a
  tagged frame cannot reach the substrate (no VLAN hopping into netd).
- **Send.** A VLAN interface's frames get the tag inserted on the way to the NIC
  (priority 0). Its MTU is 1500 and the frame on the wire 1518.
- **Between interfaces of one node.** netd's loopback of frames from one VIF to another,
  and the shortcut for a frame to a local MAC, happen only when both are on the same VLAN.
  netd never forwards between VLANs: it is not a router.
- Gratuitous ARPs for a VLAN interface go out tagged.
- A workload never builds frames, so it cannot pick or forge a tag: the tag is a property
  of the interface procd brought up, and the endpoint badge names the interface.

### 3.5 Routing inside a workload

A workload with several networks holds one netd endpoint per network. For an outbound
connection or datagram the destination picks the network:

1. the network whose subnet contains the destination, the longest prefix winning;
2. else the network with the default route: the first declared network with a gateway;
3. else `ENETUNREACH`.

A socket bound to one of the workload's addresses uses that address's network. DNS uses
the default network's servers. Per-network static routes (`routes = ["10.0.0.0/8 via ..."]`)
are left for later.

Native programs: their first network stays at ARG1, so nothing changes for existing
programs. Extra networks come later (Section 5, V5) with a small `net::ROUTE` helper in
`prism-rt` that applies the same rules.

### 3.6 Linux programs

procd passes every network endpoint in `EXEC` (one capability each, after the existing
ones) with a table of `(name, address, prefix, gateway, flags)` per network. linuxd keeps
the list per process, inherited by `fork` and `clone`, not in a node-wide table, so this is
already shaped for the one-`linuxd`-per-program model of ADR-018: in step (2) of ADR-018
procd passes the same badged capabilities to the program's own instance. Each socket
remembers the endpoint it chose (it already keeps `ep` per socket). linuxd reports no
interfaces today (no `SIOCGIFCONF`, netlink or `/proc/net`): a program learns its
addresses only from `getsockname`. Showing one `ethN` per network, in manifest order, comes
with whichever of those a program first needs.

### 3.7 Workload rows, moves and failover

- Each network gets its own MAC, made once and kept in the workload's row (`mac` for the
  first network, so Frigate's lease and DHCP reservation stay, `mac.<network>` for the
  others).
- A workload with more than one network restarts on failover rather than moving live, as
  dual-homed native workloads already do; carrying several TCP tables is later work. Frigate
  is `movable = false` anyway.
- `shared:<workload>` stays a single-network form.

## 4. What the host must provide

The node's NIC must receive the VLAN tagged. On Proxmox this means making `vmbr0`
VLAN-aware and giving `net0` a trunk that carries the camera VLAN (`trunks=125`), keeping
the untagged LAN as the native VLAN, and the switch port to piper carrying the VLAN tagged.
QEMU tests need nothing: two nodes on a socket network see each other's tagged frames.

## 5. Plan

Each step is testable on its own and leaves master working.

| Step | What | Tests |
|------|------|-------|
| V1 | `crates/prism-netcfg`: 802.1Q classify, strip and insert; the manifest's `[[network]]` list; network definitions; route choice | Host unit tests (`cargo test -p prism-netcfg`) |
| V2 | netd VLAN interfaces: `VIF_UP` VLAN field, receive classification, tagged send, loopback kept inside a VLAN, tagged ARP announcements | Unit tests from V1; QEMU check: two nodes, two VLAN workloads talk, an untagged workload and the node cannot reach them, wire capture shows the tag |
| V3 | `/etc/networks` and `net define/undefine/networks`, `[[network]]` in procd's manifest parser, several VIFs per workload with a MAC each, `use network:<name>` | QEMU checks: a granted workload gets both interfaces; without the grant it does not start and the refusal is audited |
| V4 | linuxd: networks in `EXEC`, per-process network table, route choice for `connect`/`sendto`, listen network, `ethN` | QEMU check: a Linux program reaches a peer on the VLAN and one on the LAN, and listens only on its listen network |
| V5 | Native extra networks; Frigate's manifest with `lan` + `cameras` (+ `internal` once ADR-018 step 4 lands); the live check on VM 135 | On VM 135 after the Proxmox trunk: Frigate pulls the Amcrest and the Reolink streams |

## 6. What this does not do

No routing or NAT between networks inside PrismOS, no VLANs for the node itself (the
substrate stays on the untagged LAN), no IPv6, no per-network firewall rules beyond what a
VLAN and `accept` already give, no hardware VLAN filtering.

## 7. Questions for Josh

1. What is the camera VLAN's id? (The examples use 125.)
2. On the camera VLAN, should Frigate take an address by DHCP or a static one, and which?
3. Is `vmbr0` on piper VLAN-aware already, and does the uplink carry the camera VLAN tagged?
4. Should `lan` stay open by default, or be closed like every other network so that each
   workload's LAN access is a grant too? (The draft keeps it open: that is today's
   behaviour.)

## 8. As implemented (V1 to V4)

- **prism-netcfg** (`crates/prism-netcfg`) holds the pure parts with host tests: 802.1Q
  classify, strip and insert; `[[network]]` parsing and checks; definitions; route choice.
- **netd** (`user/netd/src/vlan.rs`): as Section 3.4. A frame looped between interfaces of
  one node is kept tagged while queued, so the same classification keeps it inside its VLAN
  (local-MAC shortcut and localhost included). Priority-tagged frames (VID 0) count as
  untagged; VID 4095 is dropped. A MAC already up on one VLAN cannot be shared on another.
- **procd**: the VLAN rides in the interface's mode (`dhcp vlan 125`), so moves and remote
  starts carry it unchanged. The first network is `vif=` as before; the others are `vif+=`,
  with `networks=lan+cameras*` naming them in order (`*`: the listen network).
  `net define|undefine|networks` are admin-only (`procd::NETWORKS`); definitions are
  machine-owned store nodes, and a VLAN id can belong to one name only.
- **Grants**: authd closes every `network:<name>` an admin defines and keeps
  `network:lan` *and* `network:internal` open by default (closing `internal` would stop the
  existing gate workloads; it is already bound by `accept` and principals). The check runs
  on the leader for every network, including the single `network =` form.
- **Native programs** with `[[network]]` get the first network at ARG1 and an `internal`
  one at ARG7; any other further network refuses the start until V5.
- **Linux programs**: `EXEC` has no room for more capabilities (six per message), so procd
  sends `linux::NETWORKS` (kernel pid, the table, the endpoints) just before `EXEC`, and
  linuxd attaches it to the new process (`user/linuxd/src/netsel.rs`). The list is shared by
  the program's processes (fork and clone inherit it) and is never node-wide. `connect`,
  `sendto` and a UDP socket's first destination pick the network by Section 3.5's rules; a
  bound address picks its own network; a wildcard listener is on the listen network only;
  DNS uses the default network. The default network is the first with a gateway or that takes
  its address by DHCP (route::DHCP), so a later network's DHCP lease never takes the default
  route for a moment (V5). Addresses from DHCP are asked of netd when
  needed.
- **Tests**: `cargo test -p prism-netcfg`; `tools/test_vlan.py` (one QEMU node, NIC dump):
  grant refusal and audit, two VLAN workloads talking, an untagged workload and the node
  on the same subnet cut off, tagged frames on the wire, and, with the python-probe runtime,
  a Linux program on the LAN and a VLAN routing by destination (a forked child too) and
  listening on the VLAN only. A two-node check across a real wire is still to do.
