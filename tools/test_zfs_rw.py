#!/usr/bin/env python3
"""prism-zfs's write path, judged by real OpenZFS.

Each scenario copies the base test pool (two image files made by OpenZFS itself, see
tools/fixtures/zfs-base.sh), lets `cargo run -p prism-zfs --example rw` change the copy,
and then boots the OpenZFS VM (tools/zfs_vm.py) on it. There, before and after importing:

  * `zdb -bcc`: every block is reachable and checksums, the space maps account for
    exactly the blocks in use (no leak, nothing allocated twice), feature counts agree;
  * `zpool import`, `zpool scrub` with no errors;
  * the files the scenario expects, by SHA-256 and attributes; every file we did not
    touch still hashes as OpenZFS wrote it;
  * the per-user object counts equal the objects that exist;
  * OpenZFS then writes to the pool itself (on top of our space maps, folders and
    accounting), scrubs again, exports, and `zdb -bcc` is run once more.

    python tools/test_zfs_rw.py              # every scenario
    python tools/test_zfs_rw.py files mixed  # some
    python tools/test_zfs_rw.py --list

The VM image must exist (`python tools/zfs_vm.py --install`). A scenario takes about 20
seconds. Nothing here can reach a real disk: the writer opens regular files only.
"""
import argparse
import hashlib
import shlex
import os
import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

# The pool the scenarios start from: 'base' (tools/fixtures/zfs-base.sh, small and fresh)
# or 'aged' (tools/fixtures/zfs-aged.sh: the same files in a pool that has been used:
# fragmented, many metaslabs, blocks shared by reflink copies). PRISM_ZFS_BASE or --base.
# 'big' is zfs-base.sh run on two sparse 1.8 TiB images (tools/sparse_image.py make): the
# real pool's geometry (16 GiB metaslabs, offsets past 2^32 sectors).
BASE = os.environ.get('PRISM_ZFS_BASE', 'base')
# PRISM_ZFS_HOST="ssh -i <key> -o BatchMode=yes root@<machine>": judge with that machine's
# OpenZFS instead of the VM's (see on_host). For the Proxmox host's 2.3.4.
HOST = os.environ.get('PRISM_ZFS_HOST', '')
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import sparse_image  # noqa: E402  (copies that keep a large image's holes)
VM = ROOT / 'out' / 'zfs-vm'
INPUTS = VM / 'in'
RW = ROOT / 'target' / 'debug' / 'examples' / 'rw.exe'
# zdb's checksum pass crashes now and then on pools with blocks shared by reflink copies
# (about one run in eight on a pool only OpenZFS ever wrote, measured with 2.3.9 and
# 2.4.4), so a run that dies of a signal is repeated; what it reports when it finishes
# is what counts.
ZDB = ("t=0; while [ $t -lt 6 ]; do zdb -e -p /dev/loop0 -p /dev/loop1 -bcc tank > /tmp/zdb.txt 2>&1; [ $? -lt 128 ] && break; t=$((t+1)); done; grep -q 'No leaks' /tmp/zdb.txt && "
       "! grep -i 'mismatch\\|leaked space\\|assert\\|checksum error\\|unreachable' /tmp/zdb.txt || { tail -30 /tmp/zdb.txt; false; }")
# Everything a user can see of tank/skydrive except times: each name with its kind, size,
# mode, owner, group and link count, a file's contents (hashed), a link's target.
LISTING = ("cd /tank/skydrive && find . | LC_ALL=C sort | while read f; do stat -c '%n %F %s %a %u %g %h' \"$f\"; "
           "if [ -L \"$f\" ]; then readlink \"$f\"; elif [ -f \"$f\" ]; then sha256sum < \"$f\"; fi; done")
# One hash over the files (made by zfs-base.sh) that a scenario leaves alone.
UNTOUCHED = "cd /tank/skydrive && find {paths} -type f | grep -v '/ours-' | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1"
EVERYTHING = 'code empty link many photos hello.txt'
OBJECTS = "[ $(zfs userspace -H -p -n -o objused tank/skydrive | awk '{s+=$1} END {print s}') -eq $(find /tank/skydrive -exec stat -c %i {} + | sort -u | wc -l) ]"


def inputs():
    """Local files to write into pools: deterministic, of the kinds that matter."""
    INPUTS.mkdir(parents=True, exist_ok=True)
    r = random.Random(7)
    made = {
        'small.txt': b'written by prism-zfs\n',
        'mid.bin': r.randbytes(70000),                                       # one block, not compressible
        'big.bin': r.randbytes(900000) + b'compressible ' * 60000,           # many blocks, half compressible
        'patch.bin': r.randbytes(200000),
        'x-small': b'hello',                                                 # extended attribute values:
        'x-300': bytes(r.randrange(33, 127) for _ in range(300)),            # beyond what a dnode holds
        'x-2000': r.randbytes(2000),
        'zeros.bin': bytes(400000),                                          # holes
        'huge.bin': b''.join(r.randbytes(1 << 16) + bytes(1 << 16) for _ in range(160)),  # 20 MiB: a second tree level
    }
    for name, data in made.items():
        path = INPUTS / name
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
    return made


def base_hash(paths):
    """What `paths` of the base pool hash to (asked of OpenZFS once, then remembered)."""
    cache = VM / 'untouched.json'
    known = json.loads(cache.read_text()) if cache.exists() else {}
    stamp = f'{BASE} {(VM / f"{BASE}0.img").stat().st_mtime_ns} {paths}'
    if stamp not in known:
        copies = [VM / 'ref0.img', VM / 'ref1.img']
        for n, image in enumerate(copies):
            sparse_image.copy(VM / f'{BASE}{n}.img', image)
        done = subprocess.run([sys.executable, str(ROOT / 'tools' / 'zfs_vm.py'), '--disk', str(copies[0]), '--disk', str(copies[1]), '--',
                               'zpool import -o readonly=on -d /dev/loop0 -d /dev/loop1 tank', UNTOUCHED.format(paths=paths), '-sleep 1; zpool export tank'], capture_output=True, text=True)
        digests = [l for l in done.stdout.splitlines() if len(l) == 64 and all(c in '0123456789abcdef' for c in l)]
        if done.returncode != 0 or len(digests) != 1:
            raise SystemExit('could not hash the base pool: ' + done.stdout[-2000:])
        known[stamp] = digests[0]
        cache.write_text(json.dumps(known, indent=1))
        for image in copies:
            image.unlink()
    return known[stamp]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def expect(path, data):
    """A check that file `path` of tank/skydrive has exactly `data`."""
    return f"echo '{sha(data)}  /tank/skydrive/{path}' | sha256sum -c >/dev/null && [ $(stat -c %s '/tank/skydrive/{path}') -eq {len(data)} ]"


def scenarios():
    f = inputs()
    i = lambda name: str(INPUTS / name).replace('\\', '/')
    text = b'a line of text that compresses very well indeed\n' * 200000
    long_name = 'ours-' + 'a-very-long-name-' * 9 + '.jpeg'
    return {
        'commit': dict(
            what='three transaction groups that rewrite only the meta object set',
            ops=['touch then commit then touch then commit then touch'],
            checks=[]),
        'files': dict(
            what='new files: tiny, one block, many blocks, a second tree level, holes',
            ops=[f"put skydrive / ours-small.txt {i('small.txt')}",
                 f"put skydrive /photos ours-mid.bin {i('mid.bin')} then put skydrive /photos/2024 ours-big.bin {i('big.bin')} then commit "
                 f"then put skydrive / ours-zeros.bin {i('zeros.bin')} then put skydrive /code ours-huge.bin {i('huge.bin')}"],
            checks=[expect('ours-small.txt', f['small.txt']), expect('photos/ours-mid.bin', f['mid.bin']), expect('photos/2024/ours-big.bin', f['big.bin']),
                    expect('ours-zeros.bin', f['zeros.bin']), expect('code/ours-huge.bin', f['huge.bin']),
                    "[ \"$(stat -c '%a %u %g %h' /tank/skydrive/ours-small.txt)\" = '644 0 0 1' ]",
                    # Zeros take no space: the file is all holes.
                    "[ $(stat -c %b /tank/skydrive/ours-zeros.bin) -le 1 ]"]),
        'mixed': dict(
            what='mkdir, overwrite, truncate, remove and rmdir over four transaction groups',
            untouched='many link',
            ops=[f"mkdir skydrive / newdir then mkdir skydrive /newdir sub then put skydrive /newdir/sub a.bin {i('mid.bin')} then put skydrive /newdir big.bin {i('big.bin')} then commit "
                 f"then write skydrive /photos/2024/random.bin 1000000 {i('patch.bin')} then truncate skydrive /code/text.log 300000 then rm skydrive /photos small.bin "
                 f"then rm skydrive / hello.txt then mkdir skydrive / gone then commit then rmdir skydrive / gone then truncate skydrive /newdir/big.bin 1000001 "
                 f"then put skydrive / temp.bin {i('mid.bin')} then rm skydrive / temp.bin",
                 f"truncate skydrive /newdir/sub/a.bin 0 then write skydrive /empty 5000 {i('small.txt')}"],
            checks=[expect('newdir/big.bin', f['big.bin'][:1000001]), expect('code/text.log', text[:300000]), expect('newdir/sub/a.bin', b''),
                    expect('empty', bytes(5000) + f['small.txt']),
                    "cd /tank/skydrive && [ ! -e gone ] && [ ! -e temp.bin ] && [ ! -e hello.txt ] && [ ! -e photos/small.bin ]",
                    "cd /tank/skydrive && [ \"$(stat -c '%a %h %s' newdir)\" = '755 3 4' ] && [ \"$(stat -c '%h %s' newdir/sub)\" = '2 3' ]",
                    # The overwritten middle of OpenZFS's own file.
                    f"[ $(dd if=/tank/skydrive/photos/2024/random.bin bs=1000 skip=1000 count=200 status=none | sha256sum | cut -d' ' -f1) = {sha(f['patch.bin'])} ]"]),
        'folders': dict(
            what='folders that grow from small to large, long names, adding to and removing from a large folder OpenZFS made',
            untouched='code empty link hello.txt',
            ops=[f"mkdir skydrive / d then many skydrive /d f 3000 then put skydrive /photos {long_name} {i('small.txt')} then many skydrive /many ours- 2000 "
                 f"then commit then rm skydrive /many file-with-a-long-enough-name-5.txt then rm skydrive /d f17 then rm skydrive /many ours-1999 then many skydrive /photos/2024 n 9"],
            checks=["[ $(ls /tank/skydrive/d | wc -l) -eq 2999 ] && [ \"$(cat /tank/skydrive/d/f2999)\" = 'file 2999' ] && [ ! -e /tank/skydrive/d/f17 ]",
                    "[ $(ls /tank/skydrive/many | wc -l) -eq 4998 ] && [ \"$(cat /tank/skydrive/many/ours-1998)\" = 'file 1998' ] && [ \"$(cat /tank/skydrive/many/file-with-a-long-enough-name-2999.txt)\" = 2999 ]",
                    expect(f'photos/{long_name}', f['small.txt']),
                    "[ $(ls /tank/skydrive/photos/2024 | wc -l) -eq 10 ] && [ $(stat -c %s /tank/skydrive/d) -eq 3001 ]",
                    # Every name resolves (a folder's hash table and its listing agree).
                    "cd /tank/skydrive/many && ls | xargs stat -c %i > /dev/null && cd ../d && ls | xargs stat -c %i > /dev/null"]),
        'soak': dict(
            what='the pool left by 3000 random operations of the host soak test',
            rounds=3000, ops=[], checks=[]),
        'rename': dict(
            what='rename and move files and folders, within and between small and large folders',
            untouched='code empty link',
            ops=[f"mv skydrive / hello.txt / hello-renamed.txt then mv skydrive /photos small.bin /many moved-small.bin then mv skydrive /photos 2024 / year "
                 f"then mv skydrive /many file-with-a-long-enough-name-9.txt /year nine.txt then commit then mkdir skydrive /year deep then mv skydrive / year /photos year-in-photos "
                 f"then put skydrive /photos/year-in-photos/deep ours-new.bin {i('mid.bin')} then mv skydrive /photos/year-in-photos/deep ours-new.bin /many {long_name}"],
            checks=["cd /tank/skydrive && [ \"$(cat hello-renamed.txt)\" = 'hello from openzfs' ] && [ ! -e hello.txt ] && [ $(stat -c %s many/moved-small.bin) -eq 700 ] && [ ! -e photos/small.bin ]",
                    "cd /tank/skydrive && [ \"$(cat photos/year-in-photos/nine.txt)\" = 9 ] && [ $(stat -c %s photos/year-in-photos/random.bin) -eq 3072000 ] && [ ! -e year ] && [ ! -e photos/2024 ]",
                    expect(f'many/{long_name}', f['mid.bin']),
                    "cd /tank/skydrive && [ \"$(stat -c '%h %s' photos)\" = '3 3' ] && [ \"$(stat -c '%h %s' photos/year-in-photos)\" = '3 5' ] && [ \"$(stat -c '%h %s' photos/year-in-photos/deep)\" = '2 2' ] && [ $(ls many | wc -l) -eq 3001 ]",
                    # The parent each moved object records is what `..` and path lookups from it use.
                    "cd /tank/skydrive/photos/year-in-photos/deep && [ \"$(cd .. && pwd)\" = /tank/skydrive/photos/year-in-photos ] && find /tank/skydrive -inum $(stat -c %i /tank/skydrive/many/moved-small.bin) | grep -q moved-small"]),
        'attributes': dict(
            what='symbolic links, hard links, chmod and chown (space moves to the new owner)',
            untouched='empty link many photos',
            ops=[f"symlink skydrive / ours-link photos/2024/random.bin then symlink skydrive /photos ours-dangling ../no/such/place then ln skydrive /hello.txt /photos ours-hello-again "
                 f"then ln skydrive /hello.txt /many ours-hello-third then chmod skydrive /hello.txt 600 then chmod skydrive /code 750 then chown skydrive /code/text.log 1234 5678 "
                 f"then commit then put skydrive / ours-owned.bin {i('mid.bin')} then chown skydrive /ours-owned.bin 4321 4321 then chmod skydrive /ours-owned.bin 444 then rm skydrive / hello.txt "
                 f"then ln skydrive /link /code ours-link-to-link then chmod skydrive /photos/2024 755"],
            checks=["cd /tank/skydrive && [ \"$(readlink ours-link)\" = photos/2024/random.bin ] && [ $(stat -L -c %s ours-link) -eq 3072000 ] && [ \"$(readlink photos/ours-dangling)\" = ../no/such/place ] && [ \"$(stat -c '%a %s' ours-link)\" = '777 22' ]",
                    "cd /tank/skydrive && [ ! -e hello.txt ] && [ \"$(cat photos/ours-hello-again)\" = 'hello from openzfs' ] && [ \"$(stat -c '%h %a %i' photos/ours-hello-again)\" = \"$(stat -c '%h %a %i' many/ours-hello-third)\" ] && [ $(stat -c %h many/ours-hello-third) -eq 2 ] && [ $(stat -c %a many/ours-hello-third) -eq 600 ]",
                    "cd /tank/skydrive && [ \"$(stat -c '%a %u %g' code)\" = '750 1000 1000' ] && [ \"$(stat -c '%a %u %g' code/text.log)\" = '644 1234 5678' ] && [ \"$(stat -c '%a %u %g' ours-owned.bin)\" = '444 4321 4321' ]",
                    "cd /tank/skydrive && [ \"$(readlink code/ours-link-to-link)\" = hello.txt ] && [ $(stat -c %h link) -eq 2 ]",
                    # Access as OpenZFS enforces it from what we wrote (mode and access list): another user may read 444, not 600.
                    "cd /tank/skydrive && su -s /bin/sh nobody -c 'cat ours-owned.bin > /dev/null' && ! su -s /bin/sh nobody -c 'cat many/ours-hello-third' 2>/dev/null && ! su -s /bin/sh nobody -c 'ls code' 2>/dev/null",
                    # The space of what changed hands is charged to the new owners, to the byte.
                    "[ \"$(zfs userspace -H -p -n -o name,objused tank/skydrive | awk '$1 != 0 && $1 != \"root\"' | LC_ALL=C sort | tr '\\n\\t' '  ')\" = '1000 1 1234 1 4321 1 ' ]",
                    "zfs groupspace -H -p -n -o name,used,objused tank/skydrive | grep -q '^5678' && zfs userspace -H -p -n -o name,used tank/skydrive | grep -q '^4321'"]),
        'layouts': dict(
            what='the first file, folder and symbolic link of a dataset that had none (new attribute layouts)',
            ops=[f"put backup / ours-first.bin {i('mid.bin')} then mkdir backup / ours-dir then symlink backup /ours-dir ours-link ../ours-first.bin then commit "
                 f"then put backup /ours-dir ours-second.txt {i('small.txt')} then chown backup /ours-dir/ours-second.txt 77 88"],
            checks=[expect('../backup/ours-first.bin', f['mid.bin']), expect('../backup/ours-dir/ours-second.txt', f['small.txt']),
                    "cd /tank/backup && [ \"$(readlink ours-dir/ours-link)\" = ../ours-first.bin ] && cmp ours-dir/ours-link ours-first.bin && [ \"$(stat -c '%a %u %g' ours-dir/ours-second.txt)\" = '644 77 88' ]",
                    # OpenZFS then makes its own files there, with and beside our layouts.
                    "cd /tank/backup && echo by openzfs > theirs.txt && mkdir theirs && ln -s theirs.txt theirs-link && chmod 600 ours-first.bin && setfattr -n user.note -v hello ours-first.bin 2>/dev/null; sync; zpool sync tank; cat theirs-link | grep -q openzfs",
                    "[ $(zfs userspace -H -p -n -o objused tank/backup | awk '{s+=$1} END {print s}') -eq $(find /tank/backup -exec stat -c %i {} + | sort -u | wc -l) ]"]),
        'xattrs': dict(
            what='extended attributes: in the dnode, in a spill block, changed, removed, and the file removed',
            untouched='link many photos/2024',
            ops=[f"setxattr skydrive /hello.txt user.note {i('x-small')} then setxattr skydrive /hello.txt user.second {i('x-small')} then setxattr skydrive /empty user.big {i('x-300')} "
                 f"then setxattr skydrive /code user.dir {i('x-small')} then put skydrive / ours-x.bin {i('mid.bin')} then setxattr skydrive /ours-x.bin user.big {i('x-2000')} then commit "
                 f"then setxattr skydrive /empty user.more {i('x-2000')} then rmxattr skydrive /hello.txt user.note then setxattr skydrive /photos/small.bin user.temp {i('x-small')} "
                 f"then rmxattr skydrive /photos/small.bin user.temp then rm skydrive / ours-x.bin then put skydrive / ours-y.bin {i('small.txt')} then setxattr skydrive /ours-y.bin user.big {i('x-300')} "
                 f"then setxattr skydrive /ours-y.bin user.big {i('x-small')} then write skydrive /empty 0 {i('small.txt')}",
                 f"rmxattr skydrive /empty user.big then setxattr skydrive /code/text.log trusted.sys {i('x-300')} then rmxattr skydrive /code/text.log trusted.sys"],
            checks=["ip link set eth0 up; udhcpc -i eth0 -q -n >/dev/null 2>&1; apk add -q attr >/dev/null 2>&1; which getfattr > /dev/null",
                    "cd /tank/skydrive && [ \"$(getfattr --only-values -n user.second hello.txt)\" = hello ] && ! getfattr -n user.note hello.txt 2>/dev/null && [ \"$(getfattr --only-values -n user.dir code)\" = hello ]",
                    f"cd /tank/skydrive && [ $(getfattr --only-values -n user.more empty | sha256sum | cut -d' ' -f1) = {sha(f['x-2000'])} ] && ! getfattr -n user.big empty 2>/dev/null && [ \"$(cat empty)\" = 'written by prism-zfs' ]",
                    "cd /tank/skydrive && [ ! -e ours-x.bin ] && [ \"$(getfattr --only-values -n user.big ours-y.bin)\" = hello ] && [ -z \"$(getfattr -d -m - photos/small.bin code/text.log 2>/dev/null)\" ]",
                    # OpenZFS changes them in its turn: grows one of ours out of the dnode, shrinks one back, removes one.
                    "cd /tank/skydrive && setfattr -n user.theirs -v $(head -c 400 /dev/zero | tr '\\0' y) hello.txt && setfattr -x user.more empty && setfattr -n user.small -v s empty && setfattr -x user.dir code && sync && zpool sync tank && [ \"$(getfattr --only-values -n user.second hello.txt)\" = hello ] && [ $(getfattr --only-values -n user.theirs hello.txt | wc -c) -eq 400 ]"]),
        'replay': dict(
            what='a pool whose machine stopped dead: its intent log replayed by us gives what OpenZFS gives replaying the same pool',
            source='crashed', untouched='', ops=['replay'], checks=[], **{'import': '-f'}),
        'held': dict(
            what='a pool we stopped using without exporting it: OpenZFS refuses it as in use by another system until forced',
            ops=[f"put skydrive / ours-held.bin {i('mid.bin')} then leave-open"],
            before=["! zpool import -d /dev/loop0 -d /dev/loop1 tank 2>/tmp/refused; cat /tmp/refused; grep -q 'another system' /tmp/refused && grep -q hostid=50726973 /tmp/refused"],
            checks=[expect('ours-held.bin', f['mid.bin'])], **{'import': '-f'}),
        'groups': dict(
            what='sixty transaction groups in a row: logs of free space are folded into the maps and retired as OpenZFS does',
            ops=[' then commit then '.join(['touch'] * 30), f"put skydrive / ours-a {i('mid.bin')} then commit then " + ' then commit then '.join(['touch'] * 29)],
            checks=[expect('ours-a', f['mid.bin'])]),
        'reuse': dict(
            what='space freed by us is used again two transaction groups later, across runs',
            ops=[f"put skydrive / ours-1 {i('big.bin')} then commit then rm skydrive / ours-1 then commit then put skydrive / ours-2 {i('big.bin')} then commit "
                 f"then rm skydrive / ours-2 then commit then touch then commit then put skydrive / ours-3 {i('big.bin')}",
                 f"rm skydrive / ours-3 then put skydrive / ours-4 {i('mid.bin')}",
                 f"put skydrive / ours-5 {i('big.bin')}"],
            checks=[expect('ours-4', f['mid.bin']), expect('ours-5', f['big.bin']), "cd /tank/skydrive && [ ! -e ours-1 ] && [ ! -e ours-2 ] && [ ! -e ours-3 ]"]),
    }


def on_host(name, images, commands):
    """Judge on a real machine's OpenZFS instead of the VM's: the images are copied to a
    folder of their own there (PRISM_ZFS_HOST_DIR), the pool is imported from that folder
    only, under an alternate root inside it, and everything is removed afterwards. The
    commands are the VM's, pointed at that folder. Nothing outside the folder is named."""
    ssh = HOST.split()
    folder = os.environ.get('PRISM_ZFS_HOST_DIR', '/root/prism-zfs-test')
    def remote(script):
        return subprocess.run(ssh + ['bash -s'], input=script, capture_output=True, text=True)
    # Never beside a pool of the same name, never in a folder that holds anything else.
    ready = remote(f"if zpool list -H -o name | grep -qx tank; then echo 'a pool named tank is imported here'; exit 9; fi; mkdir -p {folder}/mnt && [ -z \"$(ls {folder} | grep -v '^mnt$')\" ] && [ -z \"$(find {folder}/mnt -mindepth 1 ! -type d)\" ] && ! grep -q \" {folder}/\" /proc/mounts")
    if ready.returncode != 0:
        return subprocess.CompletedProcess([], 1, f'$ prepare {folder}\n{ready.stdout}{ready.stderr}\n[1]\n', '')
    target = ssh[-1]
    copy = subprocess.run(['scp', '-q', *[a for a in ssh[1:-1]], *[str(i) for i in images], f'{target}:{folder}/'], capture_output=True, text=True)
    if copy.returncode != 0:
        return subprocess.CompletedProcess([], 1, f'$ copy the images\n{copy.stderr}\n[1]\n', '')
    # The pools were made on block devices, and OpenZFS wants block devices back: a
    # loop device over each image, detached again at the end.
    names = [i.name for i in images]
    loops = remote(f"losetup -f --show {folder}/{names[0]} > {folder}/l0 && losetup -f --show {folder}/{names[1]} > {folder}/l1 && cat {folder}/l0 {folder}/l1")
    devices = f'-d $(cat {folder}/l0) -d $(cat {folder}/l1)'
    lines = [] if loops.returncode == 0 else ["echo '$ loop devices'; echo \"[1]\""]
    for command in commands:
        if command.startswith('zgenhostid') or 'apk add' in command:
            continue  # the VM's own preparations
        command = command.replace('-d /dev/loop0 -d /dev/loop1', f'-R {folder}/mnt -o cachefile=none {devices}').replace('-p /dev/loop0 -p /dev/loop1', devices.replace('-d', '-p')).replace('/tank/', f'{folder}/mnt/tank/').replace('/tmp/', f'{folder}/')
        lines.append(f"echo '$ '{shlex.quote(command)}; ( {command} ) </dev/null; echo \"[$?]\"")
    done = remote('\n'.join(lines) + '\n')
    # Whatever happened: the pool is let go of and the folder emptied.
    remote(f"zpool list -H -o name | grep -qx tank && zpool export tank; for l in {folder}/l0 {folder}/l1; do [ -s $l ] && losetup -d $(cat $l); done; "
           f"rm -f {folder}/*.img {folder}/*.txt {folder}/refused {folder}/list {folder}/l0 {folder}/l1; find {folder}/mnt -xdev -depth -type d -empty -delete 2>/dev/null; rmdir {folder} 2>/dev/null; true")
    failed = any(l.startswith('[') and l.endswith(']') and l != '[0]' for l in done.stdout.splitlines())
    return subprocess.CompletedProcess([], 1 if failed or done.returncode != 0 else 0, done.stdout, done.stderr)


def soak(rounds):
    """The host soak test's final pool (thousands of random operations, each commit
    checked by our own checker) written out as soak0.img and soak1.img, with the hashes
    its files must have on a third small image that the VM reads as a disk."""
    env = dict(os.environ, PRISM_ZFS_SOAK=str(rounds), PRISM_ZFS_SOAK_OUT=str(VM), PRISM_ZFS_BASE=BASE)
    done = subprocess.run(['cargo', 'test', '-q', '-p', 'prism-zfs', '--test', 'images', 'random_operations'], cwd=ROOT, env=env, capture_output=True, text=True)
    if done.returncode != 0:
        print(done.stdout[-3000:], done.stderr[-2000:])
        return None
    listing = (VM / 'soak.sha256').read_bytes()
    (VM / 'soak-list.img').write_bytes(listing + bytes((-len(listing)) % 512 + 1024 * 1024))
    return listing.count(b'\n')


def run(name, scenario, keep):
    work = [VM / f'{name}0.img', VM / f'{name}1.img']
    extra = []
    if name == 'soak':
        files = soak(scenario['rounds'])
        if files is None:
            return False
        extra = [VM / 'soak-list.img']
        scenario = dict(scenario, checks=["tr -d '\\0' < /dev/loop2 > /tmp/list && [ $(wc -l < /tmp/list) -eq %d ] && sha256sum -c /tmp/list >/dev/null" % files,
                                          "[ $(find /tank/skydrive/soak -type f | wc -l) -eq %d ]" % files])
    else:
        for n, image in enumerate(work):
            sparse_image.copy(VM / f'{scenario.get("source", BASE)}{n}.img', image)
    if name == 'replay':
        # What OpenZFS itself makes of the same crashed pool, replaying at its mount.
        theirs = [VM / 'oracle0.img', VM / 'oracle1.img']
        for n, image in enumerate(theirs):
            sparse_image.copy(VM / f'crashed{n}.img', image)
        done = subprocess.run([sys.executable, str(ROOT / 'tools' / 'zfs_vm.py'), '--disk', str(theirs[0]), '--disk', str(theirs[1]), '--',
                               'zpool import -f -d /dev/loop0 -d /dev/loop1 tank', LISTING, LISTING + " | sha256sum | cut -d' ' -f1", '-sleep 1; zpool export tank'], capture_output=True, text=True)
        (VM / 'replay-oracle.log').write_text(done.stdout + done.stderr)
        digests = [l for l in done.stdout.splitlines() if len(l) == 64 and all(c in '0123456789abcdef' for c in l)]
        if done.returncode != 0 or len(digests) != 1:
            print('OpenZFS did not replay the crashed pool:', done.stdout[-2000:])
            return False
        scenario = dict(scenario, checks=[LISTING + ' | grep -v /many/', f"[ $({LISTING} | sha256sum | cut -d' ' -f1) = {digests[0]} ]"])
        for image in theirs:
            image.unlink()
    images = ','.join(str(p) for p in work)
    for ops in scenario['ops']:
        done = subprocess.run([str(RW), images, *ops.split()], capture_output=True, text=True)
        if done.returncode != 0:
            print(done.stdout[-2000:], done.stderr[-3000:])
            return False
    # Our own checker first: every block against the space maps, every checksum, and
    # the space each object and dataset claims against the blocks it has.
    ours = subprocess.run([str(RW.with_name('pool.exe')), 'file', images, 'check', 'data'], capture_output=True, text=True)
    if ours.returncode != 0 or 'accounting:' in ours.stdout or 'sound' not in ours.stdout:
        print(ours.stdout[-3000:], ours.stderr[-2000:])
        return False
    paths = scenario.get('untouched', EVERYTHING)
    untouched = [f"[ $({UNTOUCHED.format(paths=paths)}) = {base_hash(paths)} ]"] if paths else []
    # The VM gets a host id of its own, so that OpenZFS tells "exported" from "in use by
    # another system" (ours is another).
    commands = ['zgenhostid -f 0a0b0c0d', ZDB, *scenario.get('before', []),
                f'zpool import {scenario.get("import", "")} -d /dev/loop0 -d /dev/loop1 tank', *scenario['checks'], *untouched, OBJECTS,
                "zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors' && ! zpool status tank | grep -q 'repaired [1-9]'",
                # OpenZFS's turn to write: new data, a folder tree, and a removal.
                'cd /tank/skydrive && dd if=/dev/urandom of=by-openzfs.bin bs=1k count=900 status=none && mkdir -p x/y/z && cp code/text.log x/y/ && rm -r photos && sync && zpool sync tank',
                OBJECTS,
                "zpool scrub -w tank && zpool status tank | grep -q 'errors: No known data errors'",
                'zpool export tank', ZDB]
    if HOST:
        done = on_host(name, work, commands)
    else:
        args = [sys.executable, str(ROOT / 'tools' / 'zfs_vm.py'), '--log', str(VM / f'{name}-console.log')]
        for image in work + extra:
            args += ['--disk', str(image)]
        done = subprocess.run(args + ['--'] + commands, capture_output=True, text=True)
    (VM / f'{name}-judge.log').write_text(done.stdout + done.stderr)
    if done.returncode != 0:
        # Show the commands that failed.
        lines = done.stdout.splitlines()
        for at, line in enumerate(lines):
            if line.startswith('[') and line != '[0]':
                start = max(k for k in range(at) if lines[k].startswith('$ '))
                print('\n'.join(lines[start:at + 1])[-3000:])
        print(done.stderr[-2000:])
        return False
    if not keep:
        for image in work:
            image.unlink()
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--base', help="the pool to start from: 'base' or 'aged'")
    ap.add_argument('--keep', action='store_true', help='keep the images of passing scenarios too')
    ap.add_argument('names', nargs='*')
    options = ap.parse_args()
    if options.base:
        global BASE
        BASE = options.base
    all_scenarios = scenarios()
    if options.list:
        for name, s in all_scenarios.items():
            print(f'{name:10} {s["what"]}')
        return
    for n in (0, 1):
        if not (VM / f'{BASE}{n}.img').exists():
            raise SystemExit(f'the {BASE} pool is missing: see tools/fixtures/zfs-{BASE}.sh')
    subprocess.run(['cargo', 'build', '-q', '-p', 'prism-zfs', '--examples'], cwd=ROOT, check=True)
    failed = []
    for name in options.names or all_scenarios:
        ok = run(name, all_scenarios[name], options.keep)
        print(f'{"ok  " if ok else "FAIL"} {name}: {all_scenarios[name]["what"]}', flush=True)
        if not ok:
            failed.append(name)
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
