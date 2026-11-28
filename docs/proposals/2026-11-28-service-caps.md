# Services hold only the store, network and fabric capabilities they use (N14)

Status: design note for branch `sec2-service-caps` (2026-11-28). Finding N14 of
docs/audits/2026-11-21-security-review.md (its line references are stale: the grants are
in `user/init/src/main.rs` around 260-500 now).

## What badge 0 carries, which decides what can be narrowed

- netd: only badge 0 ("substrate") may use the node's UDP socket, set the fabric key, bring
  workload interfaces up, down, paused, exported and imported, subscribe to link events and
  mint outbound and interface endpoints (`OUTBOUND_CAP`). A badge whose low 32 bits are 0
  may also listen on the node's address; `BADGE_OUTBOUND` connects out only. TCP and UDP
  handle operations are open to every badge.
- fabricd: badge 0 may register over another registrant's name, set the key, change the
  node's name and features, and is badge 0 at every other node's registered services.
- casd: principals 0 and 1 (any session) are the machine; an unknown principal is a guest
  (system files and `public`, no writes). So a store capability is only narrower if its
  principal is neither 0 nor 1.
- authd: principals 0 and 1 act for the machine (CHECK, LIMITS, NOTE on someone else's
  badge).

## Per service

| Service | Holds today | Uses | This branch |
|---|---|---|---|
| shell | net (substrate), fabric (console), pkgd (console), procd (SHELL), auth (console), console | console, procd, auth only | **net, fabric and pkgd removed** |
| sharefsd | net (substrate) | TCP connect, send, receive, close (SMB) | **net connects out only** (`BADGE_OUTBOUND`) |
| pkgd | net (substrate), store (machine), fabric (registrant), auth, procd and auth as the console | net: HTTP to the repository; store: machine tags (`installed`, `package:`) | **net connects out only**; store stays the machine's (machine tags) |
| gpud | store (machine), fabric `service(0)` | store: `firmware:` and `cuda:` system files; fabric: FEATURE_ADD `gpu` | **store as `auth::P_READER` (guest), the default** since it was tried on the GPU VM (2026-11-28: reader store, firmware load, decoder and detector); `opt/prism/gpud-store-reader` = 0 gives the machine's as before |
| detectd | store (machine) | reads the model tagged `model onnx detector` | not done (below) |
| casd | auth (bare, SEND only), fabric `service(0)` | NOTE (audit lines); backups to other nodes' stores | not done (below) |
| authd | store (machine), fabric (registrant) | its records with machine tags, ACCESS | not done: needs the machine at casd |
| procd | net, store, fabric, auth bare with DERIVE | VIF up/down, OUTBOUND_CAP, badging every program | not done: needs substrate and DERIVE |
| fabricd | net (substrate) | the node's UDP socket, link events | not done: substrate-only operations |
| init | everything | creates the endpoints, keys | n/a |
| netd, casd, fabricd, authd | their own endpoints | serve | n/a |
| linuxd (node-wide, fallback) | net (substrate) | OUTBOUND_CAP for programs without their own network; handle operations | not done (below) |
| webd (machine workload) | badge 0 with DERIVE (`login`) | mints each person's capabilities (D3) | not done: by design |
| webd (setup mode) | net (substrate) | VIF up/down, listening on the node's address | not done: substrate-only operations |
| gate, recorderd | already badged, workload interfaces | | n/a |

## Not done, and why

- **detectd's store**: the model is not a system file. A guest or service badge would see
  it only if it were tagged `public` or a read rule covered detectd's principal; without
  that, detection loses its model. It needs a decision on how the model is shared
  (options in the report), and it is detection: not changed here.
- **gpud**: done, and the default since it was verified on the GPU VM (the reader store,
  the firmware load, the decoder and the detector with gpud-store-reader = 1). The host's
  `opt/prism/gpud-store-reader` = 0 is the fallback to the machine's store; gpud then
  says "gpud: store as the machine's (gpud-store-reader=0)".
- **casd's auth capability**: NOTE is recorded only from the machine's principals; there
  is no narrower badge that keeps the audit trail. It is already SEND only.
- **pkgd's store**: installing sets machine tags, which only the machine may.
- **linuxd's substrate network** (fallback only): it mints outbound endpoints for programs
  that have none (`OUTBOUND_CAP`, substrate-only). procd could send each program's
  outbound endpoint with EXEC instead; a change of its own (with N12's EXEC_NO_NET it is
  already not used for programs that declare no network, with that switch on).

## Tests

- tools/test_service_caps.py: the shell holds no network, fabric or pkgd capability; pkgd
  and sharefsd each say netd refused them a listen; pkgd still fetches a repository index
  from the PC; by default gpud reads a system file and is refused a create; with
  gpud-store-reader = 0 it has the machine's store and says so.
- The regression set in both modes (sharefsd: --share-media; the shell: every console test).
