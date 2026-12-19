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
            print(f'python-check: race: SIGTERM lost (delay {delay}, round {i})', flush=True)
            p.kill()
            p.wait()
print(f'python-check: race done, lost {lost}', flush=True)
time.sleep(600)
