"""Seed a workload's /config once, into the node's encrypted store, never into a boot image.

    python tools/seed_config.py <seed dir> --bind <this PC's LAN address> [--port 18090] [--workload prism-frigate]

The seed directory holds what the workload's /config should start with (Frigate: config.yml
with the camera credentials, prism.env, model_cache/...); it stays on this PC
(out/frigate-seed/config, git-ignored). This prints one `store fetch` command per file for
the node's console, each with the file's BLAKE3, then serves the files over HTTP until
each has been fetched once (Ctrl-C to stop early). On the node (an admin console):

    store fetch http://<pc>:<port>/config.yml /var/prism-frigate/config/config.yml --blake3 <digest> prism-frigate

The file lands in the store (encrypted at rest), tagged with the workload's name, which
lets the workload's service principal read and write it; a file that does not have the
digest is not kept. The launcher copies a seed only into an empty /config, so a node
already set up keeps its own. Nothing is printed of the files' contents.
"""
import argparse
import functools
import http.server
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digests(files):
    """BLAKE3 of each file (`cargo xtask digest`), in order."""
    out = subprocess.run(['cargo', 'xtask', 'digest', *map(str, files)], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def commands(seed, url, workload):
    """(relative path, `store fetch` command) for every file of the seed directory."""
    files = sorted(p for p in seed.rglob('*') if p.is_file())
    out = []
    for path, digest in zip(files, digests(files)):
        rel = path.relative_to(seed).as_posix()
        out.append((rel, f'store fetch {url}/{rel} /var/{workload}/config/{rel} --blake3 {digest} {workload}'))
    return out


def serve(seed, bind, port, wanted):
    """Serve `seed` until every file in `wanted` has been fetched once. Returns the server
    (already serving, in a thread) and an Event set when all were fetched."""
    left = set(wanted)
    done = threading.Event()

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            super().do_GET()
            left.discard(self.path.lstrip('/'))
            if not left:
                done.set()

    server = http.server.ThreadingHTTPServer((bind, port), functools.partial(Handler, directory=str(seed)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, done


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('seed', type=Path)
    parser.add_argument('--bind', required=True, help="this PC's address the node can reach (not 0.0.0.0)")
    parser.add_argument('--port', type=int, default=18090)
    parser.add_argument('--workload', default='prism-frigate')
    options = parser.parse_args()
    if not options.seed.is_dir():
        parser.error(f'{options.seed}: not a directory')
    url = f'http://{options.bind}:{options.port}'
    listed = commands(options.seed, url, options.workload)
    print(f'On the node (an admin console), once; the files are served from {url} until each was fetched:\n')
    for _, command in listed:
        print(command)
    print(flush=True)
    server, done = serve(options.seed, options.bind, options.port, [rel for rel, _ in listed])
    try:
        done.wait()
        print('every file fetched once; stopping.')
    except KeyboardInterrupt:
        print('stopped.')
    server.shutdown()
    return 0


if __name__ == '__main__':
    sys.exit(main())
