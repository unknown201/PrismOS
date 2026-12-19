# `run python-check-install`: pip (the wheel CPython ships for ensurepip, run from the wheel
# itself) installs a pure-Python wheel from a local folder into the service's home.
import glob, os, runpy, shutil, subprocess, sys

home = os.getcwd()
target = os.path.join(home, 'site')
shutil.rmtree(target, ignore_errors=True)
pip = glob.glob(os.path.join(sys.prefix, 'lib', f'python{sys.version_info.major}.{sys.version_info.minor}', 'ensurepip', '_bundled', 'pip-*.whl'))[0]
os.environ.update(PIP_NO_CACHE_DIR='1', PIP_DISABLE_PIP_VERSION_CHECK='1', HOME=home, TMPDIR=home)
sys.path.insert(0, pip)
sys.argv = ['pip', 'install', '--no-index', '--find-links', '/app/wheels', '--target', target, '--no-compile', 'prism-hello']
try:
    runpy.run_module('pip', run_name='__main__')
except SystemExit as e:
    status = e.code or 0
# A fresh interpreter imports what was installed (pip blocks such imports in its own process).
ran = subprocess.run([sys.executable, '-c', f'import sys; sys.path.insert(0, {target!r}); import prism_hello; print(prism_hello.hello())'],
                     capture_output=True, text=True)
said = ran.stdout.strip() or ran.stderr.strip()[-300:]
print(f'python-check: install: exit {status}; installed: {sorted(os.listdir(target)) if os.path.isdir(target) else None}', flush=True)
print('python-check: install', 'OK' if status == 0 and said == 'hello from a wheel' else f'FAILED: {said}', flush=True)
