# User access in PrismOS: a proposal

Status: proposal, 2026-11-01. Nothing here is implemented. It is written against the V6
specification (Sections 3.1, 3.5, 3.7, 5.4, 5.6, 5.8) and the code as of commit 96c3fba.

## 1. What the question is

Today the machine has one secret: the web token (`web token <secret>`), checked by `webd`;
the serial console is physical access and asks nothing. Everything a logged-in browser or a
console does runs with the full authority `procd` hands every program: the file system, the
store, the package manager, every node. The store shows every alias to anyone.

The request behind this proposal: an alias should be visible only to those who may read the
object, and more generally the machine should know who is acting, so that files, objects,
programs and administration can be limited per person and later per program.

## 2. What the specification already gives us

The kernel has no notion of a user and the proposal keeps it that way. What it has:

- **Capabilities with badges** (Section 3.1). A service receiving a message sees the badge of
  the capability the sender used. Badges are minted by whoever holds `DERIVE` on the
  endpoint; `webd` already uses this: a program started from a browser tab writes to a copy
  of `webd`'s endpoint badged with the command id, and `webd` routes the output by badge.
- **No ambient authority.** A program holds only the service endpoints its manifest asks
  for (`services = [...]`), granted by `procd` in fixed slots.
- **Signed manifests and a signing key** are planned (Section 5.4, stage 5a) but not built.
- **Node identity** is a MAC address (Section 3.5); nodes do not authenticate each other.
- **The store** has aliases, tags and paths (Section 5.6); `fsd` inodes carry a Unix-style
  `mode` (0o644/0o755) that nothing checks.
- **The web interface** has a TLS endpoint and a cookie login (Section 5.8).

So the raw material is there: identity can ride on badges, policy can live in the services
that own the objects, and the kernel stays small.

## 3. The model

### 3.1 Principals, not users

A *principal* is anything that can be the subject of an access decision: a person, a
program, a node, or the system itself. Each principal has a 32-bit id on a node and a
record in the store:

```
/etc/principals/<name>      object tagged `principal`, owned by `system`
  id = 7
  kind = "person" | "program" | "node" | "system"
  name = "josh"
  keys = ["ed25519:…"]        # public keys (a person's passkeys, a node's key)
  token = "blake3:…"          # optional: hash of a login token, as `web token` today
  groups = ["admins", "ops"]
  created = 1762000000
```

Ids 0 to 15 are reserved: 0 is `nobody`, 1 is `system` (what `init` and the services are),
2 is `console` (whoever sits at the serial console), 3 is `node` (this node acting on
its own behalf in the fabric). Names are aliases of keys: a person who loses a key keeps
the id and gets a new key from an admin.

Groups are principal records of kind `group` with a `members` list. Two exist from the
start: `admins` (can do anything a service lets `system` do) and `everyone`.

### 3.2 A session is a badge

Logging in produces a *session*: `(principal id, session id, expiry, how)`, kept by the
service that performed the login (`webd` for browsers, the console service for the serial
line, later `sshd`). The session is then expressed the only way the kernel understands:
**every service capability a program receives is minted with the badge
`(principal id << 32) | session id`**.

`procd` does the minting. `RUN` gains a `principal` word; `procd` accepts it only from a
caller whose own badge says it is a login service (`webd`, `console`), otherwise the program
inherits the caller's principal. A program started by `josh` from a browser tab therefore
calls `fsd`, `pkgd`, `netd` through capabilities badged `josh`, and so does every program it
starts in turn. Nothing is looked up by name at request time, nothing can be forged from
user space, and a program cannot upgrade itself: it holds no `DERIVE` on those endpoints.

Session end (logout, expiry, `kill`) is a table edit in the login service plus a broadcast
to the services, which then refuse that badge. This is coarse revocation without touching
the kernel's derivation tree (Section 3.1 lists kernel revocation as a follow-up; it is
still the long-term answer).

### 3.3 Policy lives with the object

Each service that owns things decides with the badge it sees. The rule is the same
everywhere: an **owner**, a **group**, and **rights for owner, group and everyone**, written
the Unix way because every reader knows it, plus an optional ACL object for the cases that
do not fit.

- **Store refs** (`/cas/refs`) gain `owner`, `group` and `mode` columns. Objects seeded from
  the ramdisk and installed packages are `system:everyone 0644`; a model fetched by `josh`
  is `josh:everyone 0640`; a web upload is `josh:josh 0600` until shared. The listing
  returns only refs the caller may read; `cas get` on something unreadable answers "no such
  object", so the alias and the digest stay unknown. `cas share <alias> <principal|group>
  [r|rw]` edits an ACL object (`/etc/acl/<digest>`), `cas chown`/`chmod` the columns.
  Writers may replace what an alias points at; only admins may change tags of system
  objects.
- **`fsd` inodes.** The inode has no free field, but `mode` and `kind` are `u32` with their
  upper halves unused: owner id goes into the upper 16 bits of `mode`, group id into the
  upper 16 bits of `kind`. That is a hack chosen on purpose: it means no on-disk format
  change, so no reformat of the nodes, and 65 535 principals is plenty for a house. A
  cleaner layout comes with the next format bump. Directories check `x` for lookup, files
  check `r`/`w`, `/cas/objects` is `system 0755` with objects `0644`, so the store's own
  checks are the ones that count for aliases. Linux programs under `linuxd` see the same
  bits through `stat` and `/data`.
- **`pkgd`** requires `admins` for install, update, remove and `web token`; anyone may list.
- **`procd`** lets everyone run programs under their own principal; `kill` needs ownership
  of the process (same principal) or `admins`; `realtime` latency and device capabilities
  (`gpu`, `blk`) need `admins` or a program principal that was granted them.
- **`svc`** (init) is `admins` only.
- **`netd`**: listening on ports below 1024 and raw sockets need `admins`; everything else is
  open, since the LAN is the boundary for now.

Every denial is a one-line event in an append-only store object tagged `audit`
(`/var/log/audit`), with the principal, the service, the operation and the alias, so the
first question after "why can't I see it" has an answer.

### 3.4 Program principals

A program can be a principal of its own (`kind = "program"`), so a service like `nginx`
serving `/www` or a scheduled job owns files and is granted what it needs without a person
being logged in. Its manifest names it: `principal = "nginx"`, and `procd` only honours that
when the manifest is signed by an admin (Section 5.4's signed manifests become the way a
program gets authority, which is what they were for).

### 3.5 Across nodes

Badges do not cross the fabric. A proxied request today arrives at the other node's service
under the proxy's own capability. The proposal: nodes get an Ed25519 key each (`kind =
"node"` principals), `fabricd` authenticates `HELLO` and every proxied request with it, and
the proxy carries the originating principal id in the message; the receiving `fabricd`
mints the local capability with that badge only when the sending node is trusted, which is
decided by an admin once (`nodes trust prism-f0b3`). Principal records are store objects,
so they replicate the way packages do: a node asks its peers for `/etc/principals` it does
not have. Until node keys exist, cross-node requests run as the `node` principal, which the
services treat like `everyone`.

## 4. How people log in

In order of arrival:

1. **Tokens** (now): `web token` becomes per principal, `user add josh` then `user token
   josh <secret>`; the hash lives in the principal record. The web login pane takes a name
   and a token. The serial console is `console` (an admin) unless `login <name>` is typed,
   and `logout` returns to it: the console is physical access and that should stay simple.
2. **Passkeys** (next): the web interface offers WebAuthn registration to a logged-in
   principal and login by passkey afterwards. The browser holds the private key, the node
   stores the public key in the principal record, TLS is already there (WebAuthn requires
   it). This is the right default for a browser-first machine: nothing to type, nothing to
   phish, no provider.
3. **OIDC** (optional, later): a `login.oidc` section in a node setting names a provider;
   `webd` redirects, exchanges the code (needs a TLS client in `netd` and a clock), and maps
   the subject to a principal that an admin pre-created. Never the default: a node must let
   its owner in with the internet down.

## 5. What it is not

- Not Unix users in the kernel: no uid in `Process`, no setuid, no `root`. `system` is a
  principal the services know, not a kernel mode.
- Not a mandatory-access scheme: no labels, no clearance levels. Owner/group/mode plus ACLs
  for exceptions, which is what people can reason about at a console.
- Not encryption at rest: a disk pulled from a node is readable. That is a separate decision.

## 6. Implementation plan

| Step | Work | Where |
| :--- | :--- | :--- |
| U1 | Principal records and groups as store objects; `user add|token|groups|list`; `prism-abi` principal ids and the badge layout; `procd` RUN with a principal from login services; session tables in `webd` and the console; `svc` and `pkgd` admin checks | `pkgd` (store), `procd`, `webd`, `console`, new `user` command |
| U2 | Owner/group/mode on store refs and on `fsd` inodes (packed into `mode`/`kind`); filtered `cas ls`, "no such object" for the unreadable; `cas share|chown|chmod`, `fs chown|chmod`; audit log | `pkgd`, `fsd`, `cas`, `fs`, web Store and Files panes |
| U3 | Passkeys in the web interface (WebAuthn, ES256 verified with the `p256` crate already built for the node) | `webd`, `ui` |
| U4 | Node keys, authenticated `HELLO` and proxies, principal propagation, `nodes trust` | `fabricd` |
| U5 | Program principals in signed manifests (joins stage 5a) | `procd`, `pkgd` |
| U6 | OIDC as an option; kernel capability revocation | `webd`, `netd`, kernel |

U1 and U2 are a few days each and leave the machine usable throughout: with no principal
records the services behave exactly as today (`console` is admin, the web token logs in as
admin). U3 and U4 are each about a week. The order can change; U2 is the one that answers
the original question about aliases.

## 7. Open questions for the owner

1. Should the serial console stay admin without a login? (Proposal: yes; it is physical
   access, and recovery must not depend on a key.)
2. Default visibility of a new upload or model: private to the uploader, or readable by
   everyone on the node? (Proposal: models `0640` readable by `everyone`, since they are
   big and shared; uploads `0600` until shared.)
3. One principal namespace for the whole fabric (proposed), or per node?
4. Is Unix-style owner/group/mode acceptable, or should every object carry an explicit ACL
   from the start? (Proposal: mode first, ACL objects for exceptions; the listing and the
   checks are the same code either way.)
