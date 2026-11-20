# Minimal base system, install manifests and console-only config

Status: proposal, revision 1, 2026-11-16. Branch `minimal-base` (worktree
`D:\Projects\PrismOS-wt\minimal-base`, from master). Josh asked for it on 2026-11-16:

> lets add more utilities (vim, ls, grep, git, etc..). The OS setup should be minimal
> required kernel to get setup and running, optionally a manifest can be provided that
> default installs packages. Linux, Frigate, Nginx, gpu, llm are not default tools (unless
> nginx is needed to host the webui). Other than that its config should be minimal, and a
> system config only editable via a console/terminal not the admin site.

## 1. What ships today

- The ramdisk (`out/initrd.tar`) is 106.5 MiB against a 112 MiB slot. The base system
  (services and commands) is about 16 MiB of it. The rest is the Python probe and its
  rootfs (60.5 MiB, a test probe), GPU firmware (22.7 MiB), busybox (1.1 MiB), nginx (0.8 MiB).
- All 57 `USER_PROGRAMS` are always packed, including linuxd, sharefsd, recorderd, gpud,
  detectd, llm, gpu, detect and the probes and benches. So are every non-optional file in
  `out/linux`, `fw/*`, `cuda/*` and 48 manifests. Only `frigate` says `optional = true`.
- init starts console, netd, fabricd, blkd, casd, authd, pkgd, **gpud, detectd, sharefsd,
  linuxd**, procd and shell unconditionally. `start_service` panics when a program is in
  neither the store nor the ramdisk, so dropping a file from the ramdisk crashes the boot.
- Autostart workloads: webd and gate only. **nginx is not needed for the web UI**: webd
  (native) serves it and gate (native) fronts it. nginx stays a package.
- VM 136 builds with `cargo xtask build`, then `PRISM_ROOTFS_IN_STORE=1 cargo xtask
  probe-boot --frigate`, and flashes `boot.fat`. It needs from the ramdisk: frigate-check
  and its manifests, recorderd, gpud, detectd, sharefsd, linuxd, `fw/` and `cuda/`. The
  Frigate rootfs and the detector model are already in its store. Once per machine:
  `net define cameras vlan 5`, two `policy allow` lines, `detect check` + `store tag ...
  detector`, `cluster setup`, `run prism-frigate`.

## 2. The base set

The base is what it takes to boot, set up or join a cluster, and manage the machine:

| Layer | In the base |
|---|---|
| Kernel | prism-core |
| Boot services (init starts them) | init, console, shell, netd, fabricd, blkd, casd, authd, pkgd, procd |
| Admin interface (autostart workloads) | webd, gate, `ui/`, `etc/web.*`, the installer (`install/`) |
| Commands | help, echo, uptime, caps, net, nodes, ping, hostname, services, run, ps, stop, move, kill, where, top, explain, feature, pkg, svc, route, web, cluster, user, policy, store, clear, say, plus the new utilities (Section 5) |
| Docs | `doc/` (welcome note) |

Not in the base; each becomes a package that a manifest or `pkg install` adds:

| Package | Contents | Depends on |
|---|---|---|
| `linux` | linuxd | |
| `shares` | sharefsd | |
| `gpu` | gpud, `fw/*` firmware, `cuda/*` cubins, the `gpu` command | |
| `detect` | detectd, the `detect` command | gpu |
| `recorder` | recorderd | shares |
| `llm` | the `llm` command | gpu |
| `nginx`, `busybox` | as today | linux |
| `frigate` | frigate-check, its manifests, prism-frigate (rootfs via the store) | linux, shares, detect, recorder |
| `linux-tools` | busybox, vim, git (Section 5) | linux |
| `dev-probes` | hello, fault, panic, yield, gate-probe, vlan-probe, sqlite-bench, gpu-buffer-probe, python-probe and the other test probes | |

The base ramdisk drops from 106 MiB to roughly 16 MiB. Test images keep using
`probe-boot`, which already builds its own volume.

### 2.1 Optional services in init

init keeps one fixed table of the services it knows how to wire (linuxd, sharefsd, gpud,
detectd), with the same grants as today. It starts one only when the program is available:
installed in the store (`program:<name> installed`) or bundled in the ramdisk. Its endpoint
is still created, so procd's slot layout does not change.

- `svc` gets a `start <name>` operation, used by pkgd after it installs one of these
  services. Only names in init's table can be started, so a package cannot introduce a new
  privileged service with hardware or unbadged grants. (A new service needs an init change.)
- procd asks init which optional services are running. A manifest that needs a missing one
  is refused with a clear reason, for example `busybox needs the Linux layer: pkg install
  linux`, instead of calling an endpoint that nothing serves (that call would block forever).
- WASM programs (proposal 2026-11-16-wasm) fit the same way: `wasmd` becomes an optional
  `wasm` package, and `abi = "wasm"` manifests need it.

## 3. Install manifests

An install manifest says what a machine should have beyond the base. It is optional:
without one a node boots the base and nothing else.

```toml
# system/frigate-vm136.install.toml
[install]
name = "frigate-vm136"

# Installed from the boot media when bundled there, else fetched from the package repository.
packages = ["frigate"]   # its dependencies (linux, shares, gpu, detect, recorder) follow

# Once-per-machine configuration, applied as the console (Section 4).
[[network]]
name = "cameras"
vlan = 5

[[policy]]
allow = "use network:cameras to svc:prism-frigate"
[[policy]]
allow = "use service:gpu-detect to svc:prism-frigate"

# Optional: large objects fetched into the store once (skipped when the tag is present).
# [[fetch]]
# url = "http://.../yolo.onnx"
# tags = ["model", "detector"]

[[start]]
workload = "prism-frigate"
```

Delivery, in order of precedence:

1. The host: QEMU/Proxmox fw_cfg `opt/prism/install` (same mechanism as the pool key and
   share credentials).
2. The boot media: `cargo xtask build --install <file>` bundles the file as
   `etc/install.toml` and packs the packages it names into the ramdisk, so an offline node
   needs no repository.
3. The console: `pkg apply <store path>` at any time.

How it is applied: pkgd reads it after the store opens. It installs the packages (bundled
copies first), asks init to start any optional services they bring, then applies the
configuration sections through the same service calls the console commands use, with the
console's authority. It records `install:applied <blake3 of the file>` in the store. A
manifest is applied again only when its digest changes. Applying is additive and
idempotent: it never removes a package, rule or network. Removal stays a console action
(`pkg remove`, `policy rm`). Share credentials and keys never go in a manifest; they stay in
fw_cfg.

Coordination: the security thread's step D adds manifest-declared shares (`[[share]]`,
`policy use share:<name>`). When it lands, the Frigate install manifest gains the matching
`[[policy]]` line and nothing else changes here.

## 4. System config only from the console

Built in M4 (strict reading: the machine's own console only).

**What counts as system config:** policy rules; account changes (`user
add|del|invite|tag|join|leave|limit`, and `unkey` on someone else's passkeys); networks (`net
define|undefine`); gate routes (`route add|remove`); cluster identity, certificate and key
slots (`cluster name|local|unslot`, and `setup|reset|trust`, which were already the console's);
node features and hostname (already the console's in fabricd); packages (`pkg
install|update|remove|rollback|repo|apply`); services (`svc reboot|start`); workloads (`run`
of a singleton, with or without `@node`; `stop`; `move <workload>`); and store records that
are system files or carry machine tags (`cluster-config`, `route`, `acme-config`, `web-cert`,
`backup`, ...).

**Who may change it:** a request whose badge is the machine's: principal `P_CONSOLE` (the
shell at the screen or serial line, and programs it starts) or `P_SYSTEM`, that is
`auth::is_machine(badge)`. Being an admin is not enough. A browser session, and anything
started from it (the web terminal's `run` included), runs as the person and is refused.

**Where it is checked:** authd's `decide` has a fixed verb, `configure <area>`, that passes
only for `is_machine`. No policy line can name it (`policy allow configure ...` is refused),
so nothing written anywhere grants it to the web. The services ask it before changing
anything: authd itself (policy, users, routes, cluster), procd (networks, singletons and
workload moves), pkgd (packages), init (svc). casd no longer treats an admin like the
machine: an admin may not write, tag or delete a node that is a system file or carries a
machine tag, nor set a machine tag. Every refusal is in the audit trail as `deny ... system
config can only be changed at the console`. webd answers its own write ops (`pkg`,
`useradd`, `invite`, `userdel`) the same way, and the web interface no longer shows their
controls (it says to use the console). Looking stays an admin's: `user list|rows|sessions`,
`route list`, `cluster status|slots`, `net networks`, the audit trail. So does runtime work:
running and killing programs, moving a process (`node:pid`), `user kick`, files that are not
system configuration.

**Side effects:**
- `backup` is a machine tag, so a web admin can no longer mark a file for backup; the
  console can (`store tag <file> backup`).
- Enrolling a passkey key slot (the gate's `/passkey/slot`, which unlocks a node) stays an
  admin's (role:admin): it needs the browser's passkey, so it cannot happen at the console.
  Removing one (`cluster unslot`) is the console's.
- Service principals are unchanged: the gate still writes `web-cert`, `web-key` and
  `acme-config` under its manifest's `writes`, and Frigate, recorderd and prism-frigate use
  their own principals and none of the checks above.

**Exception: setup.** The setup page creates or joins a cluster from the browser. That is
allowed because its code comes from the console (it stands for physical access, and
webd's setup badge is `P_CONSOLE`). After setup the page is gone. pkgd applies an install
manifest's configuration with console-badged procd and authd capabilities from init.

**Tested** by `tools/test_minimal_base.py --config` (tools/test_console_config.py): a web
admin with a passkey session tries webd's pkg, useradd, invite and userdel, a write and a
machine tag on a machine-tagged record, and through the web `run` op `policy allow`, `net
define`, `pkg install` and `user add`. Each is refused and the audit trail has them; the same
changes at the console succeed; the admin's own files, `ps` and the account list still work.

**Later:** a person who logs in at the console (`login <name>`; disabled today) could get a
session marked `origin = console` in authd, so their requests pass too, while a browser
session stays `origin = web`. Until then the console acts as `console`.

## 5. Utilities

The shell has no pipes, redirection, working directory or scripts today, and `store`
already does ls, find, stat, cat, put, rm, mkdir and mv. BusyBox (402 applets, including vi,
grep, sed and awk) runs only under linuxd, which is no longer in the base. So the base gets
native utilities, and the Unix ones come as an opt-in Linux package.

| Utility | How | Cost |
|---|---|---|
| ls, cat, rm, mkdir, mv, stat, find | Native: short names over the `store` code (shared in `prism-commands`) | Small: hours |
| cp, touch, head, tail, wc, grep, du, df, tree, hexdump, date, sleep | Native Rust in `prism-commands`; grep is literal plus a small regex subset | Small: a day for all |
| cd, pwd, pipes (`a \| b`), `>` | Shell: a working directory passed to commands, procd-wired pipes | Medium: shell and procd change |
| `vi` (editor) | Native minimal modal editor over the console (ANSI), saving to the store | Medium: about 1,000 lines, needs raw console input |
| vim | Linux package (static musl build in the package container), in `linux-tools` | Medium: needs termios ioctls in linuxd |
| git | Linux package (Alpine git, dynamic musl, needs fork/exec and HTTPS certificates), in `linux-tools` | Medium to high: mostly testing linuxd. A native port (gitoxide) is much larger |
| sed, awk, less, diff, tar, wget | busybox, in `linux-tools` | Already built |

## 6. Steps

Each step builds per package and runs a quick QEMU check. Nothing is deployed from this
branch; finished steps go to the "Close GPU gaps for Frigate" thread for merge and deploy.

1. **M1 Install manifest and profiles, default unchanged.** Manifest parser (host and
   no_std), `cargo xtask build --install <file>`, `system/full.install.toml` (today's
   contents) as the default, `system/frigate-vm136.install.toml`, and `system/base` (empty).
   Test: the VM 136 manifest's ramdisk holds every file Frigate needs (compared with
   today's initrd).
2. **M2 Optional services in init**, `svc start`, procd's clear refusal. Test: a base image
   boots with no linuxd, gpud, detectd or sharefsd, and `run busybox` says what to install.
3. **M3 pkgd applies the manifest** on first boot and on digest change. Test: a QEMU boot
   with a test manifest (linux + busybox) ends with busybox runnable; a reboot doesn't
   reapply it.
4. **M4 Console-only system config** (Section 4) and its QEMU test.
5. **M5 Native utilities** (Section 5, small rows).
   (Ramdisk space: with the M5 utilities the full ramdisk is 109.9 of the 112 MiB slot.
   M6, or one multi-call binary for the utilities instead of 18, relieves it.)
6. **M6 Flip the default to the base**, only after the deploy thread builds VM 136 with
   `--install system/frigate-vm136.install.toml`.
7. **Later:** `vi`, shell pipes and cwd, the `linux-tools` package (vim, git).

## 7. Open question for Josh

"Console/terminal" is read here as the machine's own console (screen and serial line)
only. The browser's terminal pane counts as the admin site, so it can't change system
config either. If you want the browser terminal to count as a terminal, the rule becomes
"a session that logged in with a second factor at the console or the web terminal", which
is weaker.
