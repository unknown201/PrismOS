# User access in PrismOS: a proposal

Status: revision 2, 2026-11-01; **steps U1 to U4 built 2026-11-03** (spec Section 5.9 describes them
as built). Written against the V6 specification (Sections 3.1, 3.5, 3.7, 5.4, 5.6, 5.8) and
the code as of commit 96c3fba; U1 was built on the CasFS store (commit 3455490 onward).

How U1 differs from this text: principals, the policy and the audit trail are store nodes
found by tag (`principal:<name>`, `policy`, `audit:<node>`), not files under `/etc`; badge 0
stays `system` so that every existing unbadged capability keeps its meaning, and `console` is
principal 1; the session id carries the issuing node's tag and other nodes confirm it with
that node's authd; fabricd carries every caller's badge across nodes (needed at once, since
a person's program reaches other nodes' procd and store through the fabric); the policy is
open by default except the services listed in Section 5.9, rather than compiled into a
snapshot (services ask authd, which refreshes its view every 5 s); budgets are per person
per node rather than per session.

How U2 differs (it was written for `fsd`, which CasFS replaced): the store enforces owners
and tags in `casd` for every request, so there are no inode owner bits; `/shared` and `/pub`
became tags (`shared`: every person reads and writes, `public`: everyone reads, plus
`share:<name>` for a person or a group), since a path must not grant anything in CasFS; a
person's aliases live in `/home/<name>` (`~`); the store refuses people the tags the
machine trusts (identity, `installed`, `principal`, `policy`, `workload`, backups); casd
gets an access table from authd rather than calling it; `cas tag|share` became `store
share|unshare`.

How U3 differs: the audit trail itself was built in U1 (one chained node per node rather
than one object per day; U3 added filters, rotation at 1 MiB and the web Audit pane); the
store limits a person's quota (bytes and nodes per node's store, the owner charged), open
handles and lookups that walk many entries rather than every request, since plain reads are
cheap and a request rate would only slow legitimate programs; netd limits sockets per
person and people's programs cannot listen at all; pkgd needs no rate limit, since
everything costly in it is an admin's; gpud is not covered (it never frees GPU memory and
serves every caller on one channel, so a per-person limit waits for GPU memory
management).

How U4 differs: authd, not webd, checks registrations and logins (webd carries the
browser's messages; a compromised webd still cannot log anyone in without their
authenticator); the `p256` and `sha2` crates are the ones rustls-rustcrypto already built;
passkeys are discoverable, so the login asks for no name; the site (rpId) is the name the
browser used, which rules out IP addresses, so the interface needs a DNS name in its
certificate before a browser on the LAN can offer passkeys.

## 1. The milestone

Several people have accounts on the machine. Each logs in, and:

- each may run only what they were given: one account runs `llm`, another runs `gpu`, an
  admin runs everything;
- each has private files nobody else sees, and there are shared and public files;
- the kernel, the console, the administration, every service and every other person's
  programs are protected from a malicious account: it cannot escalate, cannot read what it
  was not given, cannot take the machine down;
- everything that matters is in an audit trail;
- access is managed by tagging and grouping, not by editing lists per object.

Today there is one secret, the web token, and whoever has it is the machine. The serial
console asks nothing.

## 2. What the specification already gives us

The kernel has no notion of a user and the proposal keeps it that way. What it has:

- **Capabilities with badges** (Section 3.1). A service receiving a message sees the badge of
  the capability the sender used; badges are minted by whoever holds `DERIVE`. `webd`
  already routes program output by badge.
- **No ambient authority.** A program holds only the endpoints its manifest asks for
  (`services = [...]`), granted by `procd` into fixed slots. A program without the `gpu`
  endpoint cannot name the GPU, whatever it does.
- **Manifests** (Section 3.7) describe what a program needs; **signed manifests** and a
  signing key are planned (Section 5.4, stage 5a).
- **The store** has aliases, tags and paths (Section 5.6); `fsd` inodes carry a Unix `mode`
  that nothing checks.
- **The web interface** has TLS and a cookie login (Section 5.8).
- Priority bands: only `init`/`procd` may assign `realtime` (Section 3.7).

So identity can ride on badges, policy can live in the services that own the objects, and
the kernel stays small. The rest of this document is how the milestone's five points map
onto that.

## 3. The model

### 3.1 Principals

A *principal* is anything that can be the subject of an access decision: a person, a group,
a program, a node, or the system. Each has a 32-bit id and a record in the store:

```
/etc/principals/josh        object tagged `principal`, owned by `system`
  id = 7
  kind = "person"            # person | group | program | node | system
  name = "josh"
  tags = ["role:admin", "team:ml"]
  keys = ["ed25519:…"]       # passkeys (a person), the node key (a node)
  token = "blake3:…"         # optional login token hash, as `web token` is today
  members = []               # groups only
```

Ids 0 to 15 are reserved: 0 `nobody`, 1 `system` (what `init` and the services are), 2
`console` (whoever sits at the serial line), 3 `node` (this node in the fabric). Names are
aliases of keys: a person who loses a key keeps the id and gets a new key from an admin.
Groups are principals of kind `group` with members; a principal's effective tags are its own
plus those of every group it is in. `admins` and `everyone` exist from the start.

### 3.2 A session is a badge

Logging in produces a *session*: `(principal id, session id, expiry, how, from)`. It is
expressed the only way the kernel understands: **every service capability a program
receives is minted with the badge `(principal id << 32) | session id`**.

`procd` does the minting. `RUN` gains a `principal` word, accepted only from callers whose
own badge says they are a login service (`webd`, the console); any other caller's programs
inherit the caller's principal. A program started by `josh` therefore calls `fsd`, `pkgd`,
`netd` through capabilities badged `josh`, and so does everything it starts. Nothing is
looked up by name at request time, nothing can be forged from user space (the program holds
no `DERIVE` on those endpoints), and a program cannot widen its own authority.

Ending a session (logout, expiry, an admin's `user kick`) is a table edit in `authd` and a
broadcast; services then refuse the badge. That is coarse revocation without the kernel's
derivation tree (Section 3.1 lists kernel revocation as a follow-up; it remains the
long-term answer, and the badge scheme is unchanged when it arrives).

### 3.3 `authd`: one place for policy

A new service, `authd`, owns principals, groups, sessions, the policy rules and the audit
log. Services do not call it per request: each holds a compiled snapshot of the policy (a
frame `authd` publishes, with a version), so a decision is a table lookup on the badge. A
policy change bumps the version and `authd` signals the services. This keeps one source of
truth and one audit stream, and keeps the per-request path cheap.

### 3.4 Tags are the unit of policy

Objects in the store already have tags. The proposal gives tags to everything that can be
the object of a decision (store objects, file-system directories, programs, services, nodes)
and to every principal, and makes policy a list of rules that connect the two:

```
allow run   program:llm        to tag:team:ml
allow run   program:gpu        to user:bob
allow use   service:gpu        to tag:team:ml, user:bob
allow read  tag:model          to group:everyone
allow read  tag:photos         to group:family
allow write dir:/shared        to group:everyone
allow admin *                  to group:admins
```

- **Verbs:** `read`, `write`, `run` (start a program), `use` (be granted a service endpoint
  inside a program), `share` (tag or re-tag), `admin` (install, restart, users, policy).
- **What:** a program by alias, a service by name, objects by tag, a directory by path
  (applies to everything under it), or `*`.
- **Who:** a user, a group, or a tag on principals.

Rules are store objects under `/etc/policy/`, so they are versioned, signed later, and
listed with `cas ls`. "Easy management" is then: tag the thing, tag the person (or put them
in a group), and one rule joins them; nobody edits per-object lists. An explicit per-object
ACL is just a rule naming an alias instead of a tag, so there is one mechanism.

Ownership is implicit: whoever created an object or file is its owner with `read`,
`write` and `share` on it; an owner shares by tagging. There are no Unix mode bits in the
policy language. (fsd keeps the owner id in the unused upper half of each inode's `mode`
word so that no on-disk format change is needed; the group word of the first draft is
dropped, since groups are rules now.)

### 3.5 What an account may run: entitlements through the manifest

"One can run `llm`, the other `gpu`" is two rules: `allow run program:llm to user:alice`
and `allow run program:gpu to user:bob`. But both programs need the `gpu` *service*, and
`llm` also needs `net`, `fs` and `pkgd`. So a run is gated twice:

1. `procd` checks `run` on the program alias for the caller's principal.
2. For each service in the manifest's `services`, `procd` checks `use` on that service for
   the principal. A service the principal may not use is simply not granted; the program
   starts without it and fails on first use with a clear error, or `procd` refuses the run
   when the manifest marks the service `required`.

Device-backed services (`gpu`, `blk`, `irq`-level things) are `use`-able only through a rule
an admin wrote; `console`, `svc` (init) and `fabric` registration are never granted to a
person's programs at all. A user who may run `llm` but not `gpu` therefore runs `llm` with
the GPU endpoint badged as them, and cannot run `gpu` to poke registers, because `run` on
`program:gpu` was never allowed. Both decisions are logged.

### 3.6 Private, shared and public files

Two kinds of things hold data, and both get the same tags-and-rules policy:

- **Mutable files** in `fsd`: every person gets `/home/<name>`, owned by them, readable by
  nobody else until a rule says so (`allow read dir:/home/josh/pub to group:everyone`).
  `/shared` is writable by `everyone` by a default rule and is where collaboration happens;
  `/pub` is readable by everyone and writable by admins. `fsd` enforces at lookup: a
  directory a principal may not `read` is invisible, not just unreadable, so `fs ls` and
  the Files pane only show what the caller may see. Linux programs under `linuxd` are
  bound by the same checks through `/data`.
- **Objects** in the store: immutable, content-addressed, tagged. Private by default to the
  uploader (owner); shared by tagging (`cas tag models/x.gguf team:ml` plus a rule, or a
  rule on the alias). The listing returns only aliases the caller may read; `cas get` on
  anything else answers "no such object", so neither alias nor digest leaks. System objects
  (`bin/*`, `lib/*`, `etc/manifests/*`) are readable by everyone and writable by admins.

Deduplication stays content-addressed across owners: two people uploading the same file
share one object with two aliases, each visible only to its owner.

### 3.7 Protecting the machine from a malicious account

The threat is a logged-in account that is hostile: it will run whatever it can, try to read
what it should not, and try to exhaust or crash things. The gates, from the bottom up:

- **Kernel.** Unchanged: no ambient authority, a process names only what its capability
  table holds, SMEP/SMAP/NX, separate kernel mappings (Section 5.2). The proposal adds
  nothing to the kernel's trusted base; the badge is the one bit it already carries.
- **Code execution.** A person's programs come only from the store's installed packages and
  the ramdisk; an uploaded file is data and never runs. Installing is `admin`, and with
  stage 5a a package must be signed by an admin key to be installed at all. There is no
  shell interpreter with ambient authority: the shell and the web terminal only ask `procd`
  to run programs under the caller's badge.
- **Services.** `init` grants service endpoints; `procd` grants programs only what the
  manifest asks and the policy allows. `svc` (restart, reboot), `blk` (raw sectors),
  `irq`/`io` and `console` are never reachable from a person's program. `pkgd` requires
  `admin` for install, update, remove and `web token`. `netd` requires `admin` for listeners
  below 1024 and raw sockets; the LAN remains the boundary for outbound traffic for now.
- **Resources.** Each session gets a memory budget: `procd` carves a sub-pool from its
  `MemoryPool` (Section 3.1, `split`) per session and spawns the session's programs from it,
  so one account cannot take all RAM. Non-admin programs run in the `interactive` or
  `batch` bands only (`realtime` is `init`/`procd`'s to give). Thread and process counts per
  session are capped in `procd`; `netd`, `fsd` and `pkgd` rate-limit requests per badge and
  cap open sockets, open files and store space per principal (a quota in the principal
  record). A program that is killed for exceeding its budget is an audit event.
- **The console and admin.** The serial console is physical access and stays `console` (an
  admin) with no login; web sessions never receive a console capability. Admin actions
  (`admin` verb) require a session that logged in with a passkey or a token *and* belongs to
  `admins`; a `sudo`-like step-up is not needed because the rule is on the session's
  principal. Two admins is the recommended minimum so one lost key is not a lockout; the
  console is the recovery path.
- **Across nodes.** Until node keys exist (Section 3.9), proxied requests run as `node`, which
  the services treat as `everyone`: a hostile node cannot be more than a guest.

What this does not do: it does not stop a person from using the resources they were given
inefficiently, and it does not encrypt data at rest. Both are separate decisions.

### 3.8 Audit trail

`authd` keeps an append-only log as a store object stream (`/var/log/audit`, one object per
day, each entry carrying the BLAKE3 of the previous entry so the chain is tamper-evident):

```
2026-11-01T14:02:11Z login    josh      web/passkey     from 10.20.25.20
2026-11-01T14:02:40Z run      josh      program:llm     pid 7 on prism-5fb6
2026-11-01T14:02:40Z use      josh      service:gpu     granted to pid 7
2026-11-01T14:03:05Z deny     bob       run program:gpu rule none
2026-11-01T14:05:00Z share    josh      models/tinyllama… tag team:ml
2026-11-01T14:06:12Z admin    josh      pkg install nginx 0.1.0-96c3fba
2026-11-01T14:07:30Z kill     system    pid 9 (bob)     memory budget exceeded
```

Every service reports to `authd` what it decided (allow and deny for `run`, `use`, `admin`,
`share`; deny only for `read`/`write`, which are too frequent to log on success). `audit`
on the shell and an Audit pane in the web interface filter by principal, verb, tag and
time. Admins may read the log; nobody may edit it; rotation keeps the chain.

### 3.9 Across nodes

Badges do not cross the fabric. Nodes get an Ed25519 key each (`kind = "node"`
principals), `fabricd` authenticates `HELLO` and every proxied request with it, and the
proxy carries the originating principal id; the receiving `fabricd` mints the local
capability with that badge only for a node an admin trusted once (`nodes trust prism-f0b3`).
Principal and policy records are store objects and replicate the way packages do, so there
is one namespace for the whole fabric.

### 3.10 Program principals

A program can be a principal (`kind = "program"`), so `nginx` serving `/www` or a scheduled
job owns files and is granted what it needs with nobody logged in. Its manifest names it
(`principal = "nginx"`), and `procd` honours that only when the manifest is signed by an
admin: Section 5.4's signed manifests become the way a program gets standing authority.

## 4. How people log in

1. **Tokens** (now): per principal, `user add alice` then `user token alice <secret>`; the
   web login pane takes a name and a token. The console is `console` unless `login <name>`.
2. **Passkeys** (next): the web interface offers WebAuthn registration to a logged-in
   principal and login by passkey afterwards. The browser holds the private key, the node
   stores the public key, TLS is there (WebAuthn requires it). The right default for a
   browser-first machine: nothing to type, nothing to phish, no provider.
3. **OIDC** (optional, later): a provider named in a node setting, the subject mapped to a
   pre-created principal. Never the default: a node must let its owner in with the internet
   down.

## 5. What it is not

- Not Unix users in the kernel: no uid in `Process`, no setuid, no `root`.
- Not a mandatory-access scheme: tags and rules, which people can reason about at a console.
- Not encryption at rest.

## 6. Implementation plan

| Step | Work | Where |
| :--- | :--- | :--- |
| U1 | `authd`: principals, groups, tags, sessions, rules as store objects, the compiled policy frame; `user` and `policy` commands; `procd` RUN with a principal and the `run`/`use` gates; per-session memory sub-pools and process caps; `pkgd`, `svc` admin checks; web login by name and token | new `authd`, `procd`, `pkgd`, `webd`, `init`, `console` |
| U2 | Owner on `fsd` inodes, `/home/<name>`, `/shared`, `/pub`, invisible directories; owner and tag checks on store refs, filtered listing, `cas tag|share`; the Files and Store panes follow (**built** on CasFS: see the status note) | `fsd`, `pkgd`, `cas`, `fs`, `ui` |
| U3 | Audit log stream, `audit` command, Audit pane; rate limits and quotas in `netd`, `fsd`, `pkgd` | `authd`, services, `ui` |
| U4 | Passkeys (WebAuthn, ES256 verified with the `p256` crate already built for the node) | `webd`, `ui` |
| U5 | Node keys, authenticated fabric, principal propagation, `nodes trust` | `fabricd` |
| U6 | Program principals in signed manifests (joins stage 5a); OIDC option; kernel revocation | `procd`, `pkgd`, `webd`, kernel |

U1 and U2 together deliver the milestone's first three points; U3 the audit trail and the
resource side of protection; U4 the login that should be the default. With no principal
records present the services behave as today (`console` is admin, the web token logs in as
admin), so the machine stays usable throughout.

## 7. Decisions needed

1. The serial console stays admin without a login (proposed: yes, it is physical access and
   the recovery path).
2. Default visibility: a new upload or model is private to its owner until tagged (proposed),
   or readable by everyone on the node.
3. Tags and rules as the only policy language, with ownership implicit (proposed), or Unix
   mode bits alongside.
4. Per-session memory budgets: a fixed share (proposed: a quota in the principal record,
   default a quarter of RAM for a person, unlimited for admins) or best effort.
