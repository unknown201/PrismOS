# `run python-check-signals`: a signal sent to a child right after it is started arrives,
# also while the child (a shell) is becoming its command with execve. One in six was lost
# with no pause between start and signal (2026-12-19).
import subprocess, time

lost = 0
for delay in (0, 0, 0, 0.001, 0.003, 0.01, 0.03):
    for i in range(12):
        p = subprocess.Popen(['/bin/sh', '-c', 'sleep 100'])
        if delay:
            time.sleep(delay)
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            lost += 1
            print(f'python-check: signals: SIGTERM lost (pause {delay} s, round {i})', flush=True)
            p.kill()
            p.wait()
print(f'python-check: signals: 84 children ended with SIGTERM, {lost} lost', flush=True)
print('python-check: signals', 'OK' if lost == 0 else 'FAILED', flush=True)
