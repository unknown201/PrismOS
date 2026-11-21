# webd: every web session acts through its own badged capabilities (review D3)

Status: design note for branch `sec2-webd-sessions` (2026-11-21).

## What is there already

Most of what D3 asks for is how webd works on master:

- A person logs in through the gate and authd (`relying::callback`, `auth::REDEEM`). authd
  gives webd the session's badge, `principal << 32 | session`, and a secret for the
  `__Host-prism_admin` cookie. Only people with `role:admin` get one (authd refuses the
  `admin` client to anyone else).
- For each live session webd mints its own capabilities to procd, pkgd, svc, the store and
  fabricd with that badge (`mint_caps`: SEND | GRANT, no DERIVE) and makes every call of
  the request through them (`CALLER`, `c_procd()` ...). The services take the person from
  the badge (casd `Access::caller`, procd's `msg.badge()`, pkgd, svc, fabricd); none of
  them reads a user name or principal from what webd sends. webd's own badge-0
  capabilities (the machine) are used only for the login itself, `auth::SESSION`, and the
  admin checks that pass the person's badge to authd (`auth::CHECK`).
- The minting is webd's, not authd's or procd's: webd was started by procd with DERIVE on
  those services for exactly this (`login` in its manifest; `service_grants`). authd holds
  no capability to the other services and has no business minting them; procd minting per
  login would be a request per login and per service for the same result (procd would
  have to trust webd's word for the badge anyway, since authd's answer reaches webd).
- A session that ends (logout, `user kick`, expiry after 30 days, authd restarted) is seen
  by webd at the person's next request, or within 10 s on an open WebSocket, upload or
  download; webd then deletes the capabilities it minted for it.
- Without a session: the gate's assertion is checked first (only the gate reaches webd);
  then only `/auth` (says "locked"), the login redirect, the callback and the static page
  are served. In setup mode only the setup pages.
- Frigate's port 5000 is not proxied by webd or the gate (Frigate listens on its own LAN
  address, docs/frigate.md); nothing here changes it.

## The gaps, and what this branch does

1. **Another node's store, with the wrong badge.** `prism_store::Cluster` keeps the other
   nodes' store endpoints (fabricd proxies, badged with the badge of the fabric capability
   that looked them up) in one table per process. In webd the first lookup is made with
   the machine's fabric capability (to find the gate), so every person's calls to another
   node's store went out badged as the machine, or as whoever looked first. Now the table
   is kept per fabric capability: each person's lookups go through their own fabric
   capability and come back badged for them, and `Cluster::forget` deletes them when the
   session ends.
2. **Console sessions are named by the browser.** A program started from the web writes
   to a console capability badged with the command id the browser chose. Two people (or
   two tabs) choosing the same id could see each other's output, and `stdin` found a
   program by that id alone. Now webd gives every web-started program a console badge of
   its own (a counter; never 0, never reused), keeps the browser's id only to label the
   output for that connection, and takes `stdin` only from the connection that started
   the program.
3. **An ended session is noticed only when its cookie comes back.** A person who closes
   the tab and is kicked (or whose session expires) left their capabilities in webd until
   the cookie was seen again. Now webd checks every session it holds capabilities for
   every 10 s and deletes those of ended ones (and their store proxies), whether or not
   the browser is still there.
4. **A command line cannot carry fields.** `run` builds procd's `RUN` request by joining
   the command line with NULs; a NUL typed into the command line would add fields
   (procd's `as`, which it honours only from the machine and the console, so it was
   refused, but webd should not build it). A command with a NUL or other control
   character is refused by webd.

## What it does not do: programs started from the web outlive the session

Programs a person started from the web hold capabilities procd minted for their badge.
When the session ends they keep running and keep those capabilities: the kernel has no
revocation (a copy is independent of the capability it was minted from), and casd checks
the principal, not the session. Making them stop is a change the owner sees (a long job
started from the browser would die at logout), so it is not made here; the options are in
the report:

- (a) procd stops the programs a session started when authd says it ended (authd tells
  procd; procd finds them by badge). Recommended for console commands (`run` from the web
  terminal), not for workloads, which belong to the machine.
- (b) Services ask authd whether the session in a badge is live (cached), so a program's
  capabilities stop working without the program being stopped. More calls, every service.
- (c) Kernel revocation (a capability tree): the real fix for every holder, a kernel
  change of its own.

## Option (a), built on branch `sec2-session-stop` (held until the owner chooses)

- init gives authd one capability to procd, badged `procd::AUTHD_BADGE` (a principal no
  person has). It carries one request, `procd::SESSION_ENDED` (data[0] = the session's
  badge); procd refuses it on any other badge.
- authd's background thread looks at its sessions every 2 s: those gone since the last
  look have ended, whichever way (logout, `user kick`, an account removed, authd's
  sessions wiped) and those past their 30 days or whose parent is gone are let go there.
  For each it tells procd. The notice goes from that thread, never from the thread that
  answers requests, so authd never waits on procd while procd waits on authd.
- procd stops the programs started with exactly that badge (principal and session) that
  are not part of a workload: the web console's commands. Programs of the same person's
  other sessions, of the console (session 0) and workloads (the machine's, or a
  principal's session 0) are not touched.
- Not covered: a web command placed on another node (`@node`) runs under that node's
  procd, which this node's authd does not tell.
- A holder of DERIVE on procd's endpoint (init, procd itself, webd for minting a person's
  capabilities) could mint the badge (K9); authd is the only one given it.

## Tests (tools/test_gateway_login.py)

- Two people in two sessions: alice (admin) and carol (admin) each see themselves
  (`whoami`), files they write are theirs; bob (not an admin) has a signin session but no
  admin session (`locked`).
- The same command id in both sessions: each sees only its own program's output; `stdin`
  from carol to alice's program is refused.
- A forged field: a command line with NULs naming the machine's badge is refused, and the
  command it would have run does not run.
- A session ended while its browser is away (`user kick carol`): webd deletes its
  capabilities within 10 s (its log says so); her old cookie is `locked` and `/object`
  refuses it.
- Option (a): a long `sleep` from each of two sessions of alice and one of carol; a
  notice sent by a web-started program (`session-end-thief`) is refused; `user kick carol`
  stops hers, alice's logout stops the first session's, the second session's and the gate
  (a workload) run on.
- And the suites: test_gateway.py, test_console_config.py, test_iso_setup.py,
  test_cluster_setup.py, test_keyless.py.
