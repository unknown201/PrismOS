# After Frigate: Jellyfin, PhotoPrism, Chromium and Jellyseerr as PrismOS workloads

Status: draft, revision 1, 2026-11-05, for Josh's review. Written against the Frigate port
(`docs/frigate.md`), the cloud-store proposal (`2026-11-05-cloud-store-shares.md`) and the
Proxmox inventory on `host` (10.20.25.5) read on 2026-11-05.

## 1. What runs today

| Service | Where | Image / packages | State and data | Ports |
| --- | --- | --- | --- | --- |
| Jellyfin | LXC 108 (2 cores, 2 GiB, nesting) | Debian packages (jellyfin-server, jellyfin-web, jellyfin-ffmpeg) | rootfs `local-lvm:vm-108-disk-0` (16 GiB: database, metadata, transcodes); media `/mnt/torrent` = `skydrive/torrent` | 8096 |
| PhotoPrism | LXC 125 (2 cores, 3 GiB) and the compose file `photoprism.yaml` (photoprism + mariadb 11) | `photoprism/photoprism:latest`, `mariadb:11` | originals `/mnt/photos` = `skydrive/photos` (737 GB, read-mostly); storage `skydrive/config/photoprism`; database `skydrive/config/pp-mariadb` | 2342 |
| Chromium (browserless) | compose `chrome.yaml` on VM 150 | `browserless/chrome:latest` (`SYS_ADMIN`, root) | `skydrive/config/chrome` | 3000 |
| Jellyseerr | compose `overseer-compose.yaml` on VM 150 | `fallenbagel/jellyseerr:latest` (Node.js) | `skydrive/config/jellyseerr` (SQLite `db/`, `settings.json`, logs) | 5055 |

All four are ordinary Linux user-space programs; none needs a kernel module. Three of
them want the GPU for transcoding or classification (Jellyfin's ffmpeg, PhotoPrism's
TensorFlow and ffmpeg, Chromium's GPU process), none *requires* it.

## 2. What the Frigate port already gives them

Frigate brought the pieces every one of these needs: a dynamic glibc/CPython runtime
assembled from the public OCI image (`build_frigate_runtime.py` generalises into a
per-image assembler), private store mounts per service principal, shared memory, Unix
sockets, record locks, SQLite on store mounts, TCP and UDP sockets with DNS, `/proc` for
psutil-like discovery, a supervisor pattern for images that expect s6 or tini, and the
live-check fixture style (seeded configuration, API probes) for acceptance.

Each new service is therefore: (1) an image assembler profile (which prefixes of the image
to keep, the entry point to replace), (2) a manifest with its mounts and network, (3) a
launcher if the image's entry point is a shell script, (4) a seeded live check against the
real configuration, (5) whatever linuxd/netd gaps the run exposes.

## 3. Order and the expected gaps

**Jellyseerr first** (smallest): one Node.js process, SQLite, outbound HTTPS to Jellyfin,
Radarr/Sonarr and TMDB. Expected gaps: none new beyond TLS client traffic through Node
(OpenSSL in Node, TCP only) and `/app/config` on a store mount (SQLite, already proven).
Acceptance: the UI answers on 5055, signs in against Jellyfin, a search hits TMDB.

**Jellyfin second**: .NET 8 runtime (`jellyfin` binary is a .NET host; it maps large
regions, uses `membarrier`, `sched_getaffinity`, futexes, epoll, many threads) plus
jellyfin-ffmpeg for transcoding. Expected gaps: .NET's GC needs `madvise(MADV_DONTNEED)`
semantics and `mmap` of large reservations with later `mprotect` commits (both exist for
glibc arenas; the GC's card tables may need `MAP_NORESERVE` to be accepted), `inotify`
for library watching (`inotify_init1`: return `ENOSYS` first, Jellyfin tolerates it with a
warning), and `/mnt/torrent` read-only through the cloud-store share (stage R1). Streaming
without transcoding is direct play from the share; transcoding on the CPU first, NVENC with
the GPU gates. Acceptance: library scan of the share, direct play in a browser, one CPU
transcode.

**PhotoPrism third**: Go binary (like go2rtc, already running) with TensorFlow (CPU build
in the image; the GPU variant needs CUDA), libvips/ffmpeg/exiftool helpers, and MariaDB as
a second workload on the internal network (`network = "internal"`, `accept = ["svc:photoprism"]`).
Expected gaps: MariaDB wants `io_uring`/AIO (falls back on `ENOSYS`), `fallocate` (add it:
casd truncate up), `O_DIRECT` (ignore the flag), large shared `mmap` of the buffer pool
(anonymous, fine). Originals on the share read-only (R1); storage and database on the node's
store, seeded from `skydrive/config/{photoprism,pp-mariadb}` once (copy, never in place;
the originals stay untouched). Acceptance: index a folder of the originals, thumbnails and
search in the UI, faces and labels on the CPU.

**Chromium last**: `browserless/chrome` is Chromium plus a Node.js API. Chromium's sandbox
needs user namespaces or `SYS_ADMIN`, which PrismOS has no equivalent for: run it with
`--no-sandbox` inside its own service principal, which is the isolation PrismOS provides
anyway. Expected gaps: `memfd_create`, `pidfd_open`, `prctl(PR_SET_NAME/PDEATHSIG)`,
`setpriority`, X11-less headless mode needs no display, GPU process disabled
(`--disable-gpu`) until a Linux GPU interface exists. Acceptance: a headless screenshot of a
page through the browserless HTTP API on 3000.

## 4. Shared infrastructure to build along the way

- An image assembler driven by a profile file per service (prefixes, aliases, entry point,
  seed) instead of Frigate's hard-coded `assemble()`; the OCI reader and the digest store are
  already generic.
- The cloud-store share client (R1) before Jellyfin and PhotoPrism: both read their media
  from it.
- The gateway routes (`gate`) for each UI: `jellyfin.<base>`, `photos.<base>`,
  `requests.<base>`; the Frigate UI the same way.
- `/proc` additions the .NET and Node runtimes ask for (`/proc/self/maps`, `/proc/self/limits`,
  `/proc/sys/kernel/random/boot_id`, `/proc/self/mountinfo`), and the syscalls listed above.
- Package publication of large Linux runtimes: pkgd's HTTP body cap of 16 MiB is below any of
  these runtimes (Frigate's is 1.7 GiB); chunked transfers through the store's frame path.

## 5. Decisions for Josh

1. Order: Jellyseerr, Jellyfin, PhotoPrism, Chromium (smallest first, GPU-independent first)?
2. Jellyfin's database and PhotoPrism's storage/MariaDB: on the node's store, seeded once
   from the share, as proposed for Frigate's `/config`?
3. MariaDB as a separate workload on the internal network, or PhotoPrism with SQLite (its
   documentation recommends MariaDB for libraries this size)?
4. Chromium without its own sandbox (relying on the service principal) is acceptable?
