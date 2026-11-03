# One machine: workloads, not nodes

Status: accepted, revision 2, 2026-11-01. **Remote store access and opt-in backup are
implemented** (Section 7); **W1-W5 are implemented** (Sections 8-12; W3 without pre-copy; W5's replication is
opt-in, as decided). Written against the
V6 specification (Sections 3.5-3.7), the CasFS proposal and the code as of commit c57fba8.

Revision 2 (Josh's decisions, Section 6): only the minimal kernel and hardware-management
processes stay per node; disk, network, memory and hardware are one shared resource unless
a manifest says otherwise; a workload gets no inbound network and no GPU unless its
manifest requires them, and outbound traffic goes through the node's address; a leader
coordinates for now, consensus once the cluster passes three nodes; connections are reset
on a move for now; nginx and the web interface each have their own network.

## 1. The goal

Josh: *the user should not manage nodes or where things live; that is advanced
configuration, not the default. The OS decides from heuristics, hints and previous runs.
nginx, the web interface and the console are not running on both nodes: each is one
process that can be scheduled on either node and move as needed. Every process is
conceptually its own container, isolated, able to migrate between machines. nginx can get
its own IP (static or DHCP); the web interface can get its own, or share nginx's network.*

So the unit the person sees is a **workload**, and nodes are a pool of hardware the system
spreads workloads over. `run nginx` starts *the* nginx of the machine, somewhere; `@node`,
`where`, `explain` and pins stay, for people who want them.

## 2. Where we are

- `init` starts the same services on **every** node: console, netd, fabricd, blkd, casd,
  pkgd, gpud, linuxd, procd, webd, shell. Each node has its own web interface, its own
  shell, its own store, its own IP.
- `procd` places a *program* on a node (manifest hints, load) and its mover migrates plain
  programs (ProcFreeze/Export/Import), but services are never placed or moved, and Linux
  programs, GPU users and store users are pinned (their state lives in a node-local
  service).
- The network identity is the node's: netd has one interface, one MAC, one DHCP lease.
  nginx listens on "port 80 of whatever node it runs on", so moving it changes its address.
- `run x @node`, `ps` with a node column and `nodes` are everyday commands.

## 3. The model

### 3.1 Substrate and workloads

Two kinds of processes:

| Kind | What | Runs |
| :--- | :--- | :--- |
| **Substrate** | What makes a piece of hardware part of the machine: init, blkd (its disk), netd (its NIC), gpud (its GPU), the console *driver* (its serial port and framebuffer), casd (its share of the store), fabricd, procd's node agent | once per node, never moves, never seen by default |
| **Workload** | Everything a person runs or the machine offers: the web interface, nginx, shells, `llm`, commands, Linux programs, and the services that are not tied to hardware | one instance per machine by default (or as many replicas as asked), placed and moved by the system |

A workload is a container: its own capability set (only the services its manifest asks
for, as today), its own **network identity** (Section 3.3), its own **storage view**
(store mounts and tags, as linuxd mounts do today), a resource profile, and a placement
policy. It has a stable **workload id** and name that do not change when it moves; its
`<node>:<pid>` becomes an implementation detail.

### 3.2 One scheduler for the machine

Placement moves from "the `procd` that got the `run`" to one **cluster scheduler**:

- **Who decides.** The scheduler runs in the `procd` of the lowest-id live node (the
  leader). Every procd keeps the full workload table (gossiped through fabricd), so a new
  leader takes over without losing state when the old one goes away.
- **Desired state, not commands.** The table says what should run: `webd: 1 instance`,
  `nginx: 1 instance, network shared with webd`. The leader makes reality match it: it
  starts, restarts (after a crash or a lost node) and moves instances. `run nginx` adds a
  row; `kill` removes it (or kills a one-off).
- **How it chooses.** Hard constraints first (`requires = ["gpu"]`, memory, placement
  groups), then a score: free CPU and memory, latency to the components it talks to (the
  IPC traffic matrix procd already measures), affinity (workloads sharing a network go
  together), hints (`prefer`, `latency_class`), and **history**: how the workload did on
  each node before (run time, CPU, stalls, crashes), kept as store nodes tagged
  `placement-history workload:<name>`. A move needs a clear, sustained gain (the mover's
  votes and hysteresis, as today) and costs its measured migration time.
- **What people see.** `run nginx` prints "nginx started"; `ps` lists workloads with their
  state and resources; the node column, `where`, `explain`, `run x @node` and a `pin x to
  <node>` are the advanced view.

### 3.2.1 Resources are the machine's

Disk, memory, CPU and network are one shared resource by default: a workload asks for an
amount (or nothing) and the scheduler finds it on whichever node has it; it does not ask
for a node. A manifest narrows this only when it must (`requires = ["gpu"]`, a memory
floor, `pin`). Two resources are **off unless asked for**:

- **GPU**: a workload gets the `gpu` service only when its manifest requires it (and is
  then placed where a GPU is).
- **Inbound network**: a workload is not reachable from the network unless its manifest
  gives it an address (`network = "dhcp"` or `"static ..."`). Without one it may still
  connect *out*, through the address of the node it runs on (as every program does today).

### 3.3 A network identity per workload

netd stops being "the node's IP" and becomes the NIC's switch:

- **Virtual interfaces.** A workload with a network gets a virtual interface: a MAC derived
  from its workload id (locally administered, stable forever), on the node's physical NIC.
  netd receives for all of them (the NIC in promiscuous or multi-MAC mode) and delivers
  frames by destination MAC to that interface's smoltcp stack.
- **Address modes** in the manifest: `network = "dhcp"` (its own lease; the DHCP client id
  is its MAC, so the lease and therefore the address follow it across moves),
  `network = "static 10.20.25.80/24 via 10.20.25.1"`, `network = "shared:<workload>"`
  (the same interface as another workload, like a pod: they are then placed together and
  move together). Without a `network` line a workload has no address of its own and can only
  connect out, through the node it runs on (the default, Section 3.2.1).
- **Moving the address.** When a workload moves, the destination netd brings up its
  interface (same MAC, same IP) and announces it (gratuitous ARP), the source netd drops
  it, and the LAN's switches relearn the MAC on the new port. Clients keep using the same
  address.
- **Connections.** Listening sockets move with the workload. Established TCP connections
  are reset in the first version (browsers and HTTP clients reconnect); carrying smoltcp's
  socket state across (live TCP migration) is a later stage.
- The node itself keeps an address for the substrate (fabric, management); people do not
  need to know it.

### 3.4 Storage that follows workloads

A workload reads and writes the store through its storage view, wherever it runs. Today
each node has its own store, so a moved nginx would see the other node's `/www`. Two steps:

1. **Remote store access.** casd answers for its node's data over the (now encrypted)
   fabric: a workload's mounts resolve to the store on the node that holds the data, as
   proxied calls. Correct immediately, slow for bulk data.
2. **One store for the machine** (CasFS C7, chunk replication): nodes, tags and aliases are
   cluster-wide; chunks are replicated to where they are read (models next to the GPU, a
   web root next to nginx), at least twice for anything not tagged `cache`. This is also
   what makes restarting a workload after a node is lost possible without losing its data.

### 3.5 Consoles

The serial port and the framebuffer are hardware: the console *driver* stays per node. A
**shell** is a workload: a session that can run anywhere. Each physical terminal shows a
session (its own by default), and any terminal or browser tab can attach to any session.
The web interface is one workload with one address, not one per node.

## 4. What moving a service needs

Plain programs migrate today. A service workload can move when everything it holds can
be rebuilt on the destination:

| It holds | Today | Needed |
| :--- | :--- | :--- |
| Capabilities to services | named grants (procd re-grants them) | the same, plus capabilities to *substrate* services resolve to the destination node's instance |
| Memory, threads | ProcFreeze/Export/Import | as today; services with many threads and large heaps make the 2 s window too short: a pre-copy (send memory while it runs, then the dirty pages) |
| Sockets | netd's, node-local | listeners recreated on the destination's netd under the workload's interface; connections reset (3.3) |
| Linux processes | linuxd's state, node-local | linuxd exports a task (memory mirror, fds, sockets, signal state) and imports it on the destination |
| Store handles, files | casd's, node-local | remote access (3.4.1), then the cluster store (3.4.2) |
| GPU contexts | gpud's, node-local | not movable; GPU workloads stay where their GPU is (a hard constraint) |

## 5. Plan

| Step | Work | Delivers |
| :--- | :--- | :--- |
| W1 | Workload table in procd, gossiped; the leader; desired state with restart on crash; webd, nginx and shells as workloads with one instance per machine; `ps` and `run` without nodes by default; history recorded | one web interface and one nginx for the machine; the system picks the node |
| W2 | Virtual interfaces in netd (per-workload MAC, DHCP with client id, static, shared, node), gratuitous ARP on move | nginx and the web interface at their own addresses, independent of nodes |
| W3 | Moving service workloads: listener re-creation, linuxd task export/import, pre-copy; remote store access | nginx (a Linux program) and webd move between nodes and keep their addresses |
| W4 | History-driven placement and migration (score from past runs); node loss: restart elsewhere | the machine rebalances itself and survives a node going away (stateless workloads) |
| W5 | CasFS C7 (cluster store) and live TCP migration | stateful workloads survive node loss; moves do not drop connections |

## 7. Remote store access and opt-in backup (built)

Josh: *start remote access; data and processes can opt in to have their data backed up at
the cluster level.*

- **One namespace in the client.** `prism_store::Cluster` (`user/prism-store/src/cluster.rs`)
  makes every node's store one: a path is looked up here, then on the other nodes; folder
  listings and tag queries are the union of all nodes (this node wins a name clash); new
  nodes are created here, so data lands where the writer runs. Every id it returns names
  its node (`REMOTE | tag << 44 | id`, the tag being the low 16 bits of the node's fabric
  id), shown to people as `#93@prism-0001`, so later calls go straight to that node and ids
  stay valid wherever their holder runs. The federation is in the client, not in casd, so
  no casd ever waits on another (two stores calling each other would deadlock until the
  fabric times out). casd is published in the fabric as `store` (init registers it).
- **The protocol fits a proxy.** Store requests and replies were sized to the IPC buffer;
  they now fit `fabric::MAX_PROXY_WORDS` (776-byte payloads, 96 ids per FIND page), so a
  remote store answers the same protocol through a fabric proxy. Frames do not cross nodes:
  across nodes, bulk reads and writes go as 776-byte requests (slow for big files; the
  traffic is encrypted with the cluster key).
- **Who sees the machine's store.** The `store` command, webd (Files and Tags panes,
  downloads) and linuxd (every Linux program's mounts) use `Cluster`; pkgd, procd, gpud and
  init keep using their own node's store (installs, programs and firmware are per node).
- **Opt-in backup.** A node tagged `backup` is copied by its casd's backup thread (an
  ordinary client, every 10 s) to another node's store, and copied again when its content
  changes (`backup.digest`, `backup.node` attributes). The copy is tagged `backup-copy`,
  `backup-of:<node>.<id>`, `backup-alias:<path>` and keeps the original's other tags, filed
  under `/backups/<node><path>`. When the original's node is gone, a lookup of the path
  falls back to the copy. A manifest's `backup = true` tags every file a Linux program
  writes (procd adds `tags=backup` to its mounts).
- **Verified** on two QEMU nodes with the cluster key: node B listed `/shared` as the union
  of both nodes, read A's file with `store cat` and through busybox; A's `backup` file was
  copied to B; with A stopped, B still read it by its path.
- **Gaps:** a folder listing does not show backup copies of a lost node's files (only a
  lookup by path does); the backup target is the first other node (no placement, one copy);
  prism-native programs opt in by tagging, not yet by manifest; a migrated program still only
  gets its console back (W3 re-grants its services).

## 8. W1: workloads (built)

- **What a workload is.** A program whose manifest says `singleton = true`: one instance
  for the whole machine. `autostart = true` makes the machine start it unasked (webd).
  `run <program>` of a workload and `stop <workload>` change only its desired state;
  `run <program> @node` still starts an ordinary process there.
- **The table is in the store, not gossiped.** Each workload is a store node
  `/etc/workloads/<name>` tagged `workload workload:<name> backup`: content `program=`,
  `args=`, `state=running|stopped`; attributes `instance` (`node pid`), `started`,
  `restarts`, `history` (the last ~600 bytes of "started on X: its node is gone / its
  instance ended / asked to run", "stopped on X"). The `backup` tag puts a copy on another
  node; casd now copies attributes with the content and copies again when they change. The
  revision-2 plan said "gossiped"; the store already federates and survives a node, so
  gossip was not needed.
- **The leader** is the procd of the live node with the lowest fabric id. Every 2 s (at
  once after `run`/`stop`) it reads the rows (originals, then backup copies of rows whose
  node is gone), starts what should run and has no live instance (never started, exited,
  killed, node gone) with a pause of 1, 2, 4 ... 60 s between restarts, and stops what
  should not run. It waits 15 s after boot so the fabric has found the other nodes. When a
  node comes back with a stale row, the copy's newer instance wins; a second row for the
  same name (two nodes that each thought they were alone) is removed and its instance
  stopped.
- **webd** is a workload (`user/manifests/webd.manifest.toml`): procd grants it an
  endpoint of its own (`endpoint` service) and the boot image (`ramdisk`); init no longer
  starts it. **nginx** is a singleton. Components of a workload write to the console of
  the node they land on.
- **Commands.** `ps` lists workloads (state, restarts) and processes without nodes; `ps -n`
  adds the nodes. `stop <workload>`. RUN replies carry `procd::RUN_WORKLOAD`; the shell,
  `run` and webd's terminal print the message instead of waiting for an exit.
- **Verified** on two QEMU nodes: webd started once; killed, it restarted (restarts 1);
  with its node stopped it started on the other node ("its node prism-0001 is gone",
  restarts carried over); when the node came back it took the lead and kept the one
  instance; `run nginx` / `stop nginx`. On VMs 124 and 126: one webd for both consoles,
  `run nginx` and `stop nginx` from 126.
- **Gaps:** shells stay one per terminal (attaching a console to a workload is later);
  `pkg update` cannot restart webd through init's supervisor any more (the leader restarts
  it once it is killed); a network partition makes two leaders and two instances until it
  heals (consensus is for more than three nodes). (Fixed in W2: the restart pause used the
  row's `started`, another node's clock or one from before a reboot, so workloads waited
  until uptime caught up; a rebooted node's reused pid passed for a live instance. Both
  are now checked against the leader's own clock and the process's program.)

## 9. W2: workloads with addresses of their own (built)

- **Manifest.** `network = "dhcp"`, `"static <ip>/<prefix> via <gateway>"` or
  `"shared:<workload>"` in `[program]`. webd and nginx use `dhcp`. Without a `network`
  line a program has no address of its own: it connects out through its node's address
  and cannot accept connections (Decision 2).
- **Virtual interfaces in netd** (`user/netd/src/main.rs`). Next to the node's interface,
  netd runs one smoltcp interface per workload with a network: its own MAC, DHCP lease
  (link-local fallback) or static address. Received frames go to the interface their
  destination MAC names, broadcasts to all; frames between interfaces of the same node are
  looped back inside netd (the switch does not send a frame back out of the port it came
  in on); a new address is announced with three gratuitous ARPs. The virtio NIC already
  receives every frame (QEMU's default promiscuous mode); the Proxmox bridge learns the
  workload MACs from their traffic.
- **Who is on which network** comes from the badge of the caller's netd endpoint:
  0 for the substrate (init's grants: full access, the fabric's UDP port),
  `BADGE_OUTBOUND` for programs without a network (TCP_LISTEN refused, so `nc -l` gets
  EACCES), `BADGE_VIF + id` for a workload's interface. TCP calls on a handle act on the
  network the handle was made on. netd mints the badged endpoints (`OUTBOUND_CAP`,
  `VIF_UP`); init grants it DERIVE for that.
- **procd.** The leader gives each networked workload a MAC once (`mac` in its row, carried
  with backup copies), so DHCP gives it the same lease and address wherever it runs. The
  spec travels to the chosen node as a `vif=<name>;<mac>;<mode>` service; that node's
  procd brings the interface up (`VIF_UP`), grants it as `net` (Linux programs get it
  through `linux::EXEC`, flag `EXEC_NET`; linuxd keeps it per task, children inherit it),
  takes it down when the process ends, and writes the address to the row. `shared:<other>`
  reuses the other workload's MAC (netd counts the users) and runs on its node.
- **Commands.** `ps` has an ADDRESS column, `web` prints webd's own address, `net` lists the
  node's workload interfaces.
- **Found on the way:** IPC messages now carry up to six capabilities (EXEC with a rootfs and
  a network needs five; the kernel dropped the fifth without a word); linuxd's per-task
  memory mirrors moved to 33 TiB (at 16 TiB they overlapped linuxd's own frame mappings, so
  an exec could fail with AlreadyMapped once nginx ran, and slot 4 overlapped its heap).
- **Verified.** Two QEMU nodes (link-local): webd and nginx at their own addresses, reached
  from both nodes; with their node stopped both started on the other at the same
  addresses; `nc -l` without a network refused. VMs 124 and 126 on the LAN (DHCP): nginx at
  10.20.25.57 and webd at 10.20.25.119 answered `curl` from both Proxmox hosts (http, and
  https for webd); the addresses stayed across a reboot of both VMs; with VM 126 stopped,
  webd answered at 10.20.25.119 from VM 124 seven seconds later; VM 126 rejoined without
  a second instance.
- **Gaps:** a networked workload's components that use the network must land on one node
  (the interface is per node; webd and nginx have one component); the TLS certificate is
  still the node's; connections are reset on a move (Decision 4); a DHCP server that keys
  leases on something other than the MAC may hand out a new address; busybox `wget` over
  linuxd read a 29-byte page one byte short (fixed in 34a7538: linuxd dropped the bytes a
  read had no room for); a node's data does not follow its workloads (nginx's `/www`
  files on a stopped node are gone until they are tagged `backup` or W5's cluster store).

## 10. W3: service workloads move live (built)

- **What moves.** Everything but a GPU context: only `gpu` (and `placement = "fixed"`)
  pins a component now. `move <workload|node:pid> [node]` moves one by hand; procd's mover
  moves movable processes on load as before. Connections are reset (Decision 4); the
  address stays.
- **Native services (webd).** The kernel export/import carries memory and threads as
  before. The transfer now carries the process's services and its interface's address: the
  destination grants every service slot from its own node (store, fabric, pkgd, procd, svc,
  the boot image, a fresh endpoint of its own), brings the same interface (MAC) up at the
  same address while DHCP renews it, then resumes it. The source pauses the interface while
  the process is in flight (`VIF_PAUSE`: no frames, no ARP answers), so the LAN learns the
  MAC on the destination. Kernel import leaves endpoints the process only *calls* empty
  (they were the old node's services; a call fails at once instead of waiting forever);
  ones it serves come back empty. webd survives its interrupted receive and listens again
  when its listeners are gone.
- **Linux programs (nginx).** Their state lives in linuxd, so linuxd moves them
  (`user/linuxd/src/migrate.rs`): `EXPORT` writes the program and its descendants (master
  and workers) into a blob while every thread is parked in a syscall, and holds them;
  `IMPORT` builds them on the destination the way `fork` builds a child (fresh processes
  and frames with the same bytes; threads loaded with their registers and set to run their
  syscall again; descriptors, sockets, epoll sets, socket pairs and pipes with queued data,
  signal state, timers as time left, the private file system, store pins); listeners
  listen again on the program's network, connections are reset; `EXPORT_END` ends or wakes
  the originals. The blob writes each large byte string once (forked workers repeat their
  master), so nginx's three tasks travel in 2.15 MB instead of 4.18 MB.
- **Safety.** The source resumes its copy only when the destination says the import failed
  (`MIGRATE_END` is idempotent, `MIGRATE_DONE` asks again after a lost reply); the workload
  row names the new instance before the old one is marked moved, and a moved instance
  counts as alive, so the leader never starts a second one. A move asked for on another
  node runs on the holder's mover thread (waiting would block the asker's procd while the
  destination calls it).
- **Fixed on the way:** fabricd counted an earlier request's timer as a timeout of the
  current one, so a stream of proxied requests (a migration) failed after about a second.
- **Verified.** Two QEMU nodes: webd and nginx moved both ways, kept their addresses and
  served from both nodes, with and without a client fetching during the move. VMs 124 and
  126 with a LAN client polling every 100 ms: four moves each of nginx and webd, about
  1.2 s of failed requests per move, all recovered.
- **Gaps:**
  - **Pre-copy is not built.** The pause is the whole transfer: about 1.2-1.8 s for
    webd's 1.76 MB and nginx's 2.15 MB, at about 1.2 MB/s through 776-byte proxied
    requests. Pre-copy (send while it runs, then only the changed pages) or a faster
    transfer would shorten it.
  - A Linux program moves only when all its threads are parked (an idle server is; a busy
    one is retried for 2 s).
  - Shared memory between a master and its workers is copied per task (as `fork` does
    here).
  - FPU/SSE state is not carried for native threads; a Linux thread restarts its syscall.
  - Endpoints a moved process served come back empty: clients holding them (consoles
    webd minted) must find it again.
  - Found while testing, not fixed: a busybox `sh` loop forking `wget` quickly exhausts a
    QEMU node's memory (a leak per fork); busybox `wget` over linuxd reads a response
    one byte short (curl gets it whole).

## 11. W4: placement and moves by history (built)

- **The history.** One store node per workload and node,
  `/var/placement/<workload>/<node>` (tagged `placement-history history-of:<workload>
  backup`): runs, crashes, node losses, moves in, the last move's pause, run time, CPU
  time and peak memory. The leader counts starts and ends: an instance its node's procd
  still knows ended there (a crash, or a kill); one it does not went with the node (gone or
  rebooted: a node loss). The node running an instance adds its run time, CPU and memory
  every 30 s; a move records its pause on the destination. Counts and totals only (node
  clocks are their own). `where <workload>` shows it.
- **Placement.** A workload's start scores each node with it as well: a crash there
  weighs -400 per run there (so one crash in ten runs is -40), a clean run of five
  minutes or more +24, and a node that cannot give it the CPU it is known to use (load +
  its share over 90 %) or the memory it peaked at loses points. `explain <workload>`
  shows the leader's view.
- **Moves (the mover, on every node).** A move is weighed by what it changes, not by
  comparing node scores: how much more even the CPU load gets once the process's measured
  CPU use (over the last 2 s window) goes with it, so a lone busy process gains nothing by
  moving and nothing bounces back; the free memory; and for a workload its history on
  both nodes. A move must pay for its pause: the required gain is 300 plus a tenth of the
  longest pause a move of it took.
- **Verified.** Two QEMU nodes: webd killed on A restarted on B (A now scored -400), killed
  on B it came back to A; two CPU burners on A, the mover moved one to B (gain 384, 78 ms)
  and nothing moved back. VMs 124 and 126: history recorded across moves and a redeploy
  (node losses, not crashes); `where`/`explain` show it.
- **Gaps:** a `kill` of an instance counts as a crash; a Linux program's CPU and memory
  are its first process's only (its forked children live in linuxd); history never
  forgets (old crashes weigh until many clean runs dilute them); no affinity between
  workloads yet (the IPC traffic matrix is not used); the leader does not rebalance by
  itself, each node's mover moves its own processes.

## 12. W5: replicas that take over, connections that move (built)

Josh's decisions for W5: replication stays **opt-in** (the `backup` tag, or `backup = true`
in a manifest); when both sides of a replica changed, the **newest write wins** and the other
version is kept in history; **smoltcp is vendored** so connections can move.

- **Chunk-level replicas (CasFS C7).** A replicated node travels as its chunk list; only the
  chunks the other store lacks travel as bytes (pool `chunk_digests`, `has_chunk`,
  `chunk_bytes`, `stage_chunk`, `set_chunks`; store `CHUNKS`, `CHUNK_READ`, `SYNC_NEED`,
  `SYNC_CHUNK`, `SYNC_LIST`, `SYNC_SET`). Appending to a 3 MiB file sent its changed tail
  (339 KB), not the file. `set_chunks` commits a generation (staged chunks are not in the
  intent log) and always keeps the content it replaces as a version.
- **The copy takes over.** While the original's node is gone, writes to the path land in
  the copy. Each pass brings the side that changed since the two last matched to the other;
  when both changed (a partition), the newer write wins and the other side's version is kept
  (`store history`).
- **"Newer"** is a hybrid logical clock (`repl.lc`): the machine's clock when it is ahead of
  every stamp seen, else one past them. The kernel now reads the CMOS clock at boot
  (`Syscall::WallMs`; QEMU and Proxmox give the host's clock), and casd dates its pool by it.
- **Connections move.** smoltcp 0.14 lives in `third_party/smoltcp` with a TCP `Snapshot`
  (state, sequence numbers, windows, buffered bytes; `PRISMOS.md` says what changed). netd
  keeps a TCP table per network, so a handle means the same on the node an interface moves
  to; `VIF_EXPORT`/`VIF_IMPORT` carry an interface's table (listeners, backlog, connections)
  inside the move, and an arriving interface stays paused until its table is in (a segment
  meeting an empty table got a reset). A restored connection resends from the oldest
  unacknowledged byte and assumes a segment of window, so the peer answers with its real
  one. linuxd sockets keep the endpoint their handle belongs to; moved programs subscribe to
  their handles again.
- **Found on the way:** netd waited up to a second before polling again when frames sat in a
  queue (looped back between interfaces, or for a workload's interface) or when smoltcp
  asked for a sooner timer; the workload code wrote a row's backup copy as well as its
  original (they then always differed); a backup pass stopped at one node's error; reading a
  chunk 776 bytes at a time decrypted the whole 512 KiB chunk each time.
- **Verified.** Two QEMU nodes: replicas by chunks, writes to the copy while the original's
  node was stopped taken over on its return (its version in history), a partition with
  writes on both sides resolved to the later one; nginx moved during a download and "1
  connection(s) came along". VMs 124 and 126: a LAN `curl` of a 10 MiB file at 400 KB/s
  while nginx moved finished with every byte intact (exit 0, 25.6 s; the move paused nginx
  1.4 s); a 10 MiB file tagged `backup` was copied to the other VM.
- **Gaps:** replication is per node and one copy (no placement of replicas, no read
  caching near the reader, no quorum); a deleted original leaves its copy; ids name the
  original's node, so lookups by id (not by path) fail while it is gone; a true partition
  can run two leaders and two instances (W1's gap); only a workload with its own network
  keeps its connections (connections through the node's address are reset); QUIC/UDP state
  does not move; pre-copy is still not built; a download between two programs on one node
  runs at about 300 KB/s in QEMU (one CPU does the store's software encryption for both
  ends; across nodes it is fast).
- **Fixed after W5** (34a7538): linuxd dropped the bytes a read had no room for (netd had
  already taken them: every response lost its tail, the "one byte short"); `connect`
  returned before the handshake (the first request to a new address went to a socket still
  opening); an edge-triggered epoll item was not re-armed by EAGAIN (nginx was never woken
  once its buffer filled and drained between two waits: same-node downloads stopped near
  150 KB); netd also sent frames for its own interfaces out on the wire.

## 6. Decisions

1. **Per node**: only the minimal kernel and hardware-management processes (init, blkd,
   netd, gpud, the console driver, casd's share of the store, fabricd, procd's agent).
   Everything else is a workload.
2. **Shared resources**: disk, network, memory and hardware are one pool unless a manifest
   says otherwise. Network (inbound) and GPU are off unless the manifest requires them;
   outbound connections go through the node's address.
3. **Coordination**: a leader (the lowest-id live node's procd, table gossiped) for now;
   a consensus protocol once the cluster has more than three nodes.
4. **Connections on a move**: reset, for now (live TCP migration is W5).
5. **Storage order** (open): a workload that moves needs its files on the new node. Either
   *remote access first* (casd forwards reads and writes for data it does not hold to the
   node that does, over the encrypted fabric: small, correct at once, slow for big files,
   and the data still lives on one node) and the cluster store (CasFS C7: one namespace,
   chunks replicated to where they are read, survives losing a node) after; or C7 first,
   which delays moving services by that much. Proposed: remote access in W3, C7 right
   after, since decision 2 makes disk one shared resource and only C7 truly delivers that.
6. **Networks**: nginx and the web interface each get their own (`network = "dhcp"`).
