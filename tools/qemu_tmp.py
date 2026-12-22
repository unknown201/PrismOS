"""Starts a test's QEMU with a temp folder of its own for its throwaway disk overlays.

QEMU writes the overlays of `snapshot=on` drives to the temp folder and removes them when
it exits. A test ends its QEMU by killing it, so on Windows they stayed: several hundred
MiB a run, in the user's temp folder, until the system disk was full (a full disk shows
as i/o errors inside the next machine: "cannot mount the pool").

`popen(args, ...)` is `subprocess.Popen` for a QEMU command line. The temp folder is
out/qemu-tmp/<the ports on the command line>, so two runs on different ports (two
threads on one PC) never share one, and the leftovers are one run's at most: the folder
is emptied before each start. It is not emptied while the QEMU started with it last
still runs (its pid is kept in the folder); the new QEMU then gets a folder of its own
beside it.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / 'out'


def alive(pid):
    """Is process `pid` a running QEMU?"""
    if os.name == 'nt':
        said = subprocess.run(['tasklist', '/FI', f'PID eq {pid}', '/FO', 'CSV', '/NH'], capture_output=True, text=True).stdout
        return 'qemu' in said.lower()
    try:
        return 'qemu' in Path(f'/proc/{pid}/cmdline').read_bytes().decode(errors='replace').lower()
    except OSError:
        return False


def folder(args):
    """An empty temp folder for the QEMU that `args` starts."""
    ports = re.findall(r':(\d{4,5})\b', ' '.join(str(a) for a in args))
    base = OUT / 'qemu-tmp' / ('-'.join(dict.fromkeys(ports)) or 'no-port')[:80]
    for n in range(100):
        at = base if n == 0 else base.with_name(f'{base.name}.{n}')
        try:
            pid = int((at / 'pid').read_text())
        except (OSError, ValueError):
            pid = 0
        if pid and alive(pid):
            continue
        shutil.rmtree(at, ignore_errors=True)
        at.mkdir(parents=True, exist_ok=True)
        return at
    raise RuntimeError(f'a hundred QEMUs run with temp folders at {base}')


class Qemu(subprocess.Popen):
    """A test's QEMU. `own_exit` is its exit code if it had ended by itself when the test
    came to end it, None if it was still running then ('not ended yet' before that)."""
    own_exit = 'not ended yet'

    def _seen(self):
        if self.own_exit == 'not ended yet':
            self.own_exit = self.poll()

    def kill(self):
        self._seen()
        super().kill()

    def terminate(self):
        self._seen()
        super().terminate()


# The QEMU the tool started last, for `run`.
LAST = None


def popen(args, **kwargs):
    global LAST
    at = folder(args)
    env = dict(kwargs.pop('env', None) or os.environ, TMP=str(at), TEMP=str(at), TMPDIR=str(at))
    process = LAST = Qemu(args, env=env, **kwargs)
    (at / 'pid').write_text(str(process.pid))
    return process


def run(tool, main, logs):
    """A test tool's `main()`, as its last line: a run that fails (an exit code that is
    not 0, or an exception) keeps its `logs` (the guest's serial output, QEMU's own) in a
    folder of its own, out/failed-logs/<time>-<tool>, with a note saying whether QEMU had
    ended by itself. The next run writes the same log files again; a failure's were lost
    that way more than once."""
    import datetime
    import sys
    import traceback
    code, why = 0, ''
    try:
        code = main() or 0
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (1 if e.code else 0)
        why = '' if isinstance(e.code, int) or not e.code else str(e.code)
    except BaseException:
        code, why = 1, traceback.format_exc()
        sys.stderr.write(why)
    # (No QEMU started: a mistyped option or a missing file. The log files are an earlier
    # run's then, and nothing is kept.)
    if code and LAST is not None:
        try:
            stamp = f'{datetime.datetime.now():%Y%m%d-%H%M%S}-{tool}'
            at = OUT / 'failed-logs' / stamp
            # Two failures in one second each keep their own folder.
            for n in range(2, 100):
                if not at.exists():
                    break
                at = OUT / 'failed-logs' / f'{stamp}-{n}'
            at.mkdir(parents=True)
            for log in logs:
                if Path(log).is_file():
                    shutil.copyfile(log, at / Path(log).name)
            own = getattr(LAST, 'own_exit', 'no QEMU was started')
            qemu = ('QEMU was still running when the test ended it' if own is None
                    else f'QEMU had ended by itself: exit code {own}' if isinstance(own, int)
                    else f'QEMU: {own}' if LAST is None or LAST.poll() is None else f'QEMU had ended by itself: exit code {LAST.poll()}')
            serial = next((Path(log) for log in logs if 'serial' in Path(log).name), None)
            said = serial.stat().st_size if serial and serial.is_file() else 0
            (at / 'note.txt').write_text(f'{" ".join(sys.argv)}\nexit code {code}\n{qemu}\nbytes from the guest: {said}\n{why}', encoding='utf-8')
            print(f'{tool}: the logs of this failed run are kept in {at}', flush=True)
        except OSError as e:
            print(f'{tool}: could not keep the logs of this failed run: {e}', flush=True)
    sys.exit(code)
