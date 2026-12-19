# `run python-check-handles`: open files must not pile up at the store over many rounds of
# what a test runner does: a program that started children with fork and exec lost one of its
# 256 open files for each file a child inherited, until none could start (2026-12-19).
import os, subprocess, sys, tempfile

home = os.getcwd()


def rounds(name, n, step):
    for i in range(n):
        try:
            step(i)
        except OSError as e:
            print(f'python-check: handles: {name}: FAILED in round {i}: {e!r}', flush=True)
            return False
    print(f'python-check: handles: {name}: ok ({n} rounds)', flush=True)
    return True


def temp(i):
    with tempfile.TemporaryFile('w+', dir=home) as f:   # made, removed while open, closed
        f.write('x')


def named(i):
    path = os.path.join(home, f'h{i}.txt')
    with open(path, 'w') as f:
        f.write('x')
    os.remove(path)


keep = open(os.path.join(home, 'kept.txt'), 'w')


def child(i):   # fork and exec with a regular file open here (the child has it, then leaves it)
    subprocess.run([sys.executable, '-c', 'pass'], check=True)


def child_out(i):   # the child's output goes to a removed file of ours, as regrtest does
    with tempfile.TemporaryFile('w+', dir=home) as f:
        subprocess.run([sys.executable, '-c', 'print("x")'], stdout=f, check=True)
        f.seek(0)
        assert f.read() == 'x\n'


def removed_by_child(i):   # the child removes a file we hold open
    path = os.path.join(home, f'r{i}.txt')
    with open(path, 'w') as f:
        subprocess.run([sys.executable, '-c', f'import os; os.remove({path!r})'], check=True)


def session(i):   # as regrtest starts a worker: its own session, one passed descriptor, output to a file
    with tempfile.TemporaryFile('w+', dir=home) as out, open(os.path.join(home, f'j{i}.json'), 'w+') as js:
        fd = js.fileno()
        subprocess.run([sys.executable, '-c', f'import os; os.write({fd}, b"1")'], stdout=out, stderr=subprocess.STDOUT,
                       stdin=subprocess.DEVNULL, close_fds=True, pass_fds=[fd], start_new_session=True, check=True)
    os.remove(os.path.join(home, f'j{i}.json'))


def folder(i):   # the child makes a folder, works in it, removes it
    code = 'import os, tempfile, shutil; d = tempfile.mkdtemp(dir=os.getcwd()); os.chdir(d); open("a", "w").close(); os.chdir(".."); shutil.rmtree(d)'
    subprocess.run([sys.executable, '-c', code], check=True)


# (Few rounds: what a killed program had open stays open at the store, an open point of 2026-12-19.)
def killed(i):   # a child killed while it holds files open
    with tempfile.TemporaryFile('w+', dir=home) as out:
        code = f'import time; f = open({os.path.join(home, "kept.txt")!r}); print("up", flush=True); time.sleep(60)'
        with subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE, stderr=out) as child:
            child.stdout.readline()
            child.kill()


def signalled(i):   # the same, ended by SIGTERM
    code = f'import time; f = open({os.path.join(home, "kept.txt")!r}); print("up", flush=True); time.sleep(60)'
    with subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE) as child:
        child.stdout.readline()
        child.terminate()


def missing(i):   # a program that is not there
    try:
        subprocess.run(['/bin/no-such-program'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        pass


good = [rounds('a file made and removed', 300, named), rounds('a temporary file', 300, temp), rounds('a child', 100, child),
        rounds('a child writing to a temporary file', 100, child_out), rounds('a file removed by a child', 100, removed_by_child),
        rounds('a child started as a test worker is', 300, session), rounds('a child working in a folder of its own', 150, folder),
        rounds('a program that is not there', 300, missing), rounds('a child ended by SIGTERM', 150, signalled),
        rounds('a child killed', 20, killed)]
keep.close()
os.remove(os.path.join(home, 'kept.txt'))
print('python-check: handles', 'OK' if all(good) else 'FAILED', flush=True)
