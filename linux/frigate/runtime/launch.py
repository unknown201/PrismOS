"""PrismOS supervisor for the unmodified upstream Frigate runtime.

The Docker image starts go2rtc, nginx and Frigate under s6; PrismOS has no s6 and no
shell tooling (tempio, jq, openssl), so this process does what those run scripts do:
prepare the environment, render nginx's generated includes, write go2rtc's config and
keep the three programs running. It exits with Frigate's status when Frigate ends, so
procd's workload supervision decides about a restart.

Files under /opt/prism/seed/config are copied into an empty /config on first start
(development images carry the operator's configuration and model there).
"""
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

CONFIG_DIR = '/config'
SEED_DIR = '/opt/prism/seed'
ENV_FILE = CONFIG_DIR + '/prism.env'
# The launcher's switches alone (no passwords in it), read after prism.env: an operator
# can put one in place or take it away (`store fetch`, `store rm`) without reading or
# rewriting the file that holds the cameras' passwords.
SWITCHES_FILE = CONFIG_DIR + '/prism-switches.env'
GO2RTC_CONFIG = '/dev/shm/go2rtc.yaml'
NGINX = '/usr/local/nginx/sbin/nginx'
NGINX_CONF = '/usr/local/nginx/conf'
GO2RTC = '/usr/local/go2rtc/bin/go2rtc'
PYTHON = sys.executable or '/usr/bin/python3.11'
CERT_DIR = '/etc/letsencrypt/live/frigate'


def log(message):
    print(f'[prism-frigate] {message}', flush=True)


def load_env_file():
    """KEY=VALUE lines; only FRIGATE_* names (RTSP passwords and the like), TZ and this
    launcher's own switches (PRISM_RECORDER, PRISM_GPU_DECODE, PRISM_RECORDER_SHARE_SPOOL,
    PRISM_RECORDER_WATCH, PRISM_RECORDER_DECODE) are exported; from prism-switches.env only
    the switches."""
    lines = []
    for path, switches_only in ((ENV_FILE, False), (SWITCHES_FILE, True)):
        try:
            with open(path, encoding='utf-8') as source:
                lines += [(line, switches_only) for line in source.read().splitlines()]
        except FileNotFoundError:
            pass
    for line, switches_only in lines:
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        key = key.strip()
        if (not switches_only and re.fullmatch(r'FRIGATE_[A-Z0-9_]+', key)) or key in ('TZ', 'PRISM_RECORDER', 'PRISM_GPU_DECODE', 'PRISM_RECORDER_SHARE_SPOOL', 'PRISM_RECORDER_WATCH', 'PRISM_RECORDER_DECODE'):
            os.environ[key] = value.strip().strip('"').strip("'")
    zone = os.environ.get('TZ', '')
    zone_file = f'/usr/share/zoneinfo/{zone}'
    if re.fullmatch(r'[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)*', zone) and os.path.isfile(zone_file):
        # The children inherit this file view: every process reads the same local zone.
        try:
            if os.path.islink('/etc/localtime') or os.path.exists('/etc/localtime'):
                os.remove('/etc/localtime')
            os.symlink(zone_file, '/etc/localtime')
        except OSError as error:
            log(f'cannot point /etc/localtime at {zone}: {error}')


def seed_config():
    os.makedirs(CONFIG_DIR, exist_ok=True)
    present = [n for n in ('config.yml', 'config.yaml', 'config.json') if os.path.isfile(os.path.join(CONFIG_DIR, n))]
    seed = os.path.join(SEED_DIR, 'config')
    if present or not os.path.isdir(seed):
        return
    log(f'seeding an empty {CONFIG_DIR} from {seed}')
    for root, _dirs, files in os.walk(seed):
        relative = os.path.relpath(root, seed)
        target = CONFIG_DIR if relative == '.' else os.path.join(CONFIG_DIR, relative)
        os.makedirs(target, exist_ok=True)
        for name in files:
            destination = os.path.join(target, name)
            if not os.path.exists(destination):
                shutil.copyfile(os.path.join(root, name), destination)


def prepare_environment():
    os.environ.setdefault('PATH', '/usr/local/go2rtc/bin:/usr/local/nginx/sbin:/usr/local/bin:/usr/bin:/bin')
    os.environ.setdefault('DEFAULT_FFMPEG_VERSION', '7.0')
    os.environ.setdefault('INCLUDED_FFMPEG_VERSIONS', '7.0')
    os.environ.setdefault('OPENCV_FFMPEG_LOGLEVEL', '8')
    os.environ.setdefault('TOKENIZERS_PARALLELISM', 'false')
    os.environ.setdefault('TRANSFORMERS_NO_ADVISORY_WARNINGS', '1')
    os.environ.setdefault('HAILORT_LOGGER_PATH', 'NONE')
    os.environ.setdefault('PYTHONDONTWRITEBYTECODE', '1')
    os.environ.setdefault('OPENBLAS_NUM_THREADS', '1')
    os.environ.setdefault('OMP_NUM_THREADS', '1')
    load_env_file()
    if 'LIBAVFORMAT_VERSION_MAJOR' not in os.environ:
        os.environ['LIBAVFORMAT_VERSION_MAJOR'] = libavformat_major()
    # /dev/shm holds flat named objects on PrismOS (no directories), so nginx's proxy
    # cache lives under /tmp instead (see render_nginx). The other directories are in
    # this process's file view, which the children inherit through fork and exec.
    for directory in ('/tmp/nginx_cache', '/usr/local/nginx/logs', '/tmp/cache', '/media/frigate',
                      '/etc/letsencrypt/www', CERT_DIR, '/var/run'):
        os.makedirs(directory, exist_ok=True)


def libavformat_major():
    """What the s6 scripts grep out of `ffmpeg -version` (ffmpeg 7.0 ships libavformat 61)."""
    ffmpeg = f'/usr/lib/ffmpeg/{os.environ["DEFAULT_FFMPEG_VERSION"]}/bin/ffmpeg'
    try:
        output = subprocess.run([ffmpeg, '-version'], capture_output=True, text=True, timeout=60).stdout
        match = re.search(r'libavformat\W+(\d+)', output)
        if match:
            return match.group(1)
    except (OSError, subprocess.SubprocessError) as error:
        log(f'ffmpeg version probe failed: {error}')
    return '61'


def frigate_config():
    """The raw configuration mapping, as the nginx/go2rtc helpers read it (may be empty)."""
    sys.path.insert(0, '/opt/frigate')
    try:
        from frigate.util.config import find_config_file
    finally:
        sys.path.remove('/opt/frigate')
    path = find_config_file()
    try:
        with open(path, encoding='utf-8') as source:
            text = source.read()
    except FileNotFoundError:
        return {}
    if path.endswith('.json'):
        return json.loads(text) or {}
    from ruamel.yaml import YAML
    return YAML().load(text) or {}


FRIGATE_API_APP = '/opt/frigate/frigate/api/app.py'


def point_logs_api(app=FRIGATE_API_APP, log_dir=None):
    """Frigate's Logs page (/api/logs/<service>) reads s6's /dev/shm/logs/<service>/current;
    here /dev/shm holds flat objects (no directories) and each child's log is
    LOG_DIR/<service>.log, so the API is pointed there. Returns how many it changed."""
    log_dir = log_dir or LOG_DIR
    with open(app, encoding='utf-8') as source:
        text = source.read()
    changed = 0
    for service in ('frigate', 'go2rtc', 'nginx'):
        old = f'"/dev/shm/logs/{service}/current"'
        if old in text:
            text = text.replace(old, f'"{log_dir}/{service}.log"')
            changed += 1
    if changed:
        with open(app, 'w', encoding='utf-8') as target:
            target.write(text)
    return changed


def render_nginx(config):
    cpus = min(max(os.cpu_count() or 1, 1), 4)
    conf = os.path.join(NGINX_CONF, 'nginx.conf')
    with open(conf, encoding='utf-8') as source:
        text = source.read()
    text = re.sub(r'worker_processes \w+;', f'worker_processes {cpus};', text)
    text = text.replace('proxy_cache_path /dev/shm/nginx_cache ', 'proxy_cache_path /tmp/nginx_cache ')
    # No Linux AIO (io_setup) here; nginx would log an emergency per worker and fall back anyway.
    text = text.replace('\n        aio on;\n', '\n        aio off;\n')
    with open(conf, 'w', encoding='utf-8') as target:
        target.write(text)

    base_path = os.environ.get('FRIGATE_BASE_PATH', '')
    base = ''
    if base_path:
        base = (f'location = {base_path} {{\n    return 302 {base_path}/;\n}}\n\n'
                f'location ^~ {base_path}/ {{\n    rewrite ^{base_path}/(.*) /$1 break;\n'
                '    proxy_pass $scheme://127.0.0.1:8971;\n    proxy_http_version 1.1;\n'
                '    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection "upgrade";\n'
                f'    proxy_set_header Host $host;\n    proxy_set_header X-Ingress-Path {base_path};\n'
                '    access_log off;\n}\n')
    with open(os.path.join(NGINX_CONF, 'base_path.conf'), 'w', encoding='utf-8') as target:
        target.write(base)

    tls = config.get('tls', {'enabled': True}) if isinstance(config, dict) else {'enabled': True}
    certs = all(os.path.isfile(os.path.join(CERT_DIR, n)) for n in ('fullchain.pem', 'privkey.pem'))
    listen = '# intended for internal traffic, not protected by auth\nlisten 5000;\n\n'
    if tls.get('enabled', True) and certs:
        listen += ('# intended for external traffic, protected by auth\nlisten 8971 ssl;\n\n'
                   f'ssl_certificate {CERT_DIR}/fullchain.pem;\nssl_certificate_key {CERT_DIR}/privkey.pem;\n'
                   'ssl_session_timeout 1d;\nssl_session_cache shared:MozSSL:10m;\nssl_session_tickets off;\n'
                   'ssl_protocols TLSv1.3;\nssl_prefer_server_ciphers off;\n'
                   'add_header Strict-Transport-Security "max-age=63072000" always;\n'
                   'location /.well-known/acme-challenge/ {\n    default_type "text/plain";\n    root /etc/letsencrypt/www;\n}\n')
    else:
        if tls.get('enabled', True):
            # No openssl in this runtime to make the self-signed default; the cluster
            # gateway terminates TLS in front of the workload instead.
            log('no TLS certificate under ' + CERT_DIR + '; port 8971 serves plain HTTP')
        listen += '# intended for external traffic, protected by auth\nlisten 8971;\n'
    with open(os.path.join(NGINX_CONF, 'listen.conf'), 'w', encoding='utf-8') as target:
        target.write(listen)


LOG_DIR = CONFIG_DIR + '/logs'
# Each child's log is bounded: at LOG_LIMIT bytes it moves to <name>.log.1 (replacing the
# last one) and a new file starts, so the three logs never pass 6 x LOG_LIMIT of the
# workload's store quota.
LOG_LIMIT = 8 << 20
# The console is the serial line: a write there blocks the writer for tens of milliseconds
# (linuxd sends each Linux write to fd 1/2 to the console synchronously). Only important
# lines are echoed, each distinct one at most once per ECHO_REPEAT seconds, no more than
# ECHO_LIMIT per ECHO_WINDOW, by a thread of their own so a pump never waits on the console.
ECHO_LIMIT, ECHO_WINDOW, ECHO_REPEAT, SUMMARY_EVERY = 10, 10.0, 60.0, 60.0
ECHO_LINE_MAX = 240
IMPORTANT = re.compile(
    r'\b(ERROR|CRITICAL|FATAL)\b|^Traceback \(most recent call last\)'
    r'|\[(emerg|alert|crit)\]|\b(FTL|PNC)\b|panic:|Disk quota exceeded|No space left')
# Known, harmless or per-camera chatter that matches IMPORTANT and stays in the log file:
# nginx without Linux AIO (one per worker), ffmpeg's RTSP warnings forwarded by Frigate.
NOISE = re.compile(
    r'io_setup\(\) failed|Last message repeated|CSeq \d+ expected|Timestamps are unset'
    r'|non monotonically increasing dts')


# Lines echoed after an echoed "Traceback" line.
TRACEBACK_LINES = 30


def signature(line):
    return re.sub(r'0x[0-9a-f]+|\d+', 'N', line)[:120]


class Echo(threading.Thread):
    """The one writer of child lines to the console (see ECHO_LIMIT)."""
    pending = None  # set by the first Echo()

    def __init__(self):
        super().__init__(name='echo', daemon=True)
        Echo.pending = queue.Queue(maxsize=64)

    @classmethod
    def put(cls, line):
        try:
            cls.pending.put_nowait(line)
            return True
        except queue.Full:  # the console is behind, the line stays in the log file
            return False

    def run(self):
        while True:
            print(self.pending.get(), flush=True)


class LogFile:
    """A child's log on the store, rotated at LOG_LIMIT."""

    def __init__(self, name):
        self.path = os.path.join(LOG_DIR, f'{name}.log')
        self.file = open(self.path, 'ab', buffering=0)
        try:
            self.size = os.fstat(self.file.fileno()).st_size
        except OSError:
            self.size = 0

    def write(self, data):
        if self.size + len(data) > LOG_LIMIT:
            self.rotate()
        try:
            self.file.write(data)
            self.size += len(data)
        except OSError:
            pass

    def rotate(self):
        self.file.close()
        try:
            os.replace(self.path, self.path + '.1')
        except OSError:
            pass  # without a rename the file is started over below
        self.file = open(self.path, 'wb', buffering=0)
        self.size = 0

    def close(self):
        self.file.close()


class Pump(threading.Thread):
    """Copy a child's output to its log file; echo important lines, rarely."""
    echoed, window_start = 0, 0.0
    last_seen = {}
    lock = threading.Lock()

    def __init__(self, name, pipe):
        super().__init__(name=f'pump:{name}', daemon=True)
        self.child_name, self.pipe = name, pipe
        self.suppressed, self.summary_at = 0, time.monotonic()
        self.traceback_lines = 0

    def run(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        try:
            target = LogFile(self.child_name)
        except OSError as error:
            log(f'{self.child_name}: no log file ({error}); only important lines reach the console')
            target = None
        for raw in self.pipe:
            if target is not None:
                target.write(raw)
            # ffmpeg's progress uses carriage returns: the last segment is the message.
            line = raw.decode(errors='replace').rstrip().rsplit('\r', 1)[-1].strip()
            if self.traceback_lines > 0 and line:
                # The lines of a traceback that was echoed: the console is kept on the
                # host, the log file is rotated away by whatever follows the failure.
                self.traceback_lines -= 1
                log(f'{self.child_name}: | {line[:300]}')
            elif IMPORTANT.search(line) and not NOISE.search(line) and self.echo(line):
                if line.startswith('Traceback (most recent call last)'):
                    self.traceback_lines = TRACEBACK_LINES
            else:
                self.suppressed += 1
            now = time.monotonic()
            if now - self.summary_at >= SUMMARY_EVERY:
                self.summarize(now)
        if self.suppressed:
            self.summarize(time.monotonic())
        if target is not None:
            target.close()

    def summarize(self, now):
        if self.suppressed:
            Echo.put(f'[prism-frigate] {self.child_name}: {self.suppressed} line(s) in the last '
                     f'{now - self.summary_at:.0f}s not shown; see {LOG_DIR}/{self.child_name}.log')
        self.suppressed, self.summary_at = 0, now

    @classmethod
    def echo(cls, line):
        now = time.monotonic()
        key = signature(line)
        with cls.lock:
            if now - cls.last_seen.get(key, -ECHO_REPEAT) < ECHO_REPEAT:
                return False
            if now - cls.window_start > ECHO_WINDOW:
                cls.window_start, cls.echoed = now, 0
            if cls.echoed >= ECHO_LIMIT:
                return False
            cls.echoed += 1
            if len(cls.last_seen) > 512:
                cls.last_seen.clear()
            cls.last_seen[key] = now
        if len(line) > ECHO_LINE_MAX:
            line = line[:ECHO_LINE_MAX] + ' ...'
        return Echo.put(line)


class Child:
    def __init__(self, name, command, cwd=None, restart=True):
        self.name, self.command, self.cwd, self.restart = name, command, cwd, restart
        self.process = None
        self.started = 0.0
        self.failures = 0

    def start(self):
        self.started = time.monotonic()
        self.process = subprocess.Popen(self.command, cwd=self.cwd, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        Pump(self.name, self.process.stdout).start()
        log(f'{self.name} started (pid {self.process.pid}); log {LOG_DIR}/{self.name}.log')

    def poll(self):
        return None if self.process is None else self.process.poll()

    def stop(self, sig=signal.SIGTERM):
        if self.process is not None and self.process.poll() is None:
            try:
                self.process.send_signal(sig)
            except OSError:
                pass


def run_go2rtc_config():
    if os.path.exists(GO2RTC_CONFIG):
        os.unlink(GO2RTC_CONFIG)
    result = subprocess.run([PYTHON, '/usr/local/go2rtc/create_config.py'], cwd='/opt/frigate')
    if result.returncode != 0:
        log(f'go2rtc configuration failed ({result.returncode}); go2rtc runs with an empty config')
        with open(GO2RTC_CONFIG, 'w', encoding='utf-8') as target:
            target.write('api:\n  listen: "127.0.0.1:1984"\n  origin: "*"\nlog:\n  format: text\n')
        return
    bind_go2rtc_api()


def bind_go2rtc_api():
    """go2rtc's API on this workload's localhost only, unless config.yml's go2rtc section
    says where. In Docker port 1984 stays inside the container unless published; a PrismOS
    workload has its own LAN address, and go2rtc listens on every address by default:
    its API, with no login, answered the LAN with the cameras' URLs and passwords
    (/api/config, /api/streams). Frigate reaches it through nginx (/live/..., /api/go2rtc/...),
    which is where Frigate's authentication applies."""
    try:
        from ruamel.yaml import YAML
        yaml = YAML()
        with open(GO2RTC_CONFIG, encoding='utf-8') as source:
            config = yaml.load(source) or {}
        api = config.get('api')
        if api is None:
            api = config['api'] = {}
        if api.get('listen') is None:
            api['listen'] = '127.0.0.1:1984'
            with open(GO2RTC_CONFIG, 'w', encoding='utf-8') as target:
                yaml.dump(config, target)
        log(f"go2rtc's API listens on {api['listen']}")
    except Exception as error:  # go2rtc then listens as upstream's default (every address)
        log(f"go2rtc's API could not be kept to localhost: {error!r}")


RECORDER_CONF = os.path.join(CONFIG_DIR, 'prism-recorder.conf')
RECORDER_SPOOL = '/media/frigate/spool'


def prepare_recorder(config, enabled):
    """The native recorder (`recorderd`, a component of this workload): its cameras, one
    `# written <unix seconds>` line, then a `name url` line each with the credentials filled in as Frigate would, and the
    environment that makes Frigate take finished segments from its spool instead of
    running a record FFmpeg (the overlay in tools/build_frigate_runtime.py). Without it
    the file is removed, so a recorder left from another start records nothing."""
    if not enabled:
        try:
            os.unlink(RECORDER_CONF)
        except OSError:
            pass
        return
    variables = {k: v for k, v in os.environ.items() if k.startswith('FRIGATE_')}
    everywhere = bool((config.get('record') or {}).get('enabled'))
    lines = []
    for name, camera in (config.get('cameras') or {}).items():
        camera = camera or {}
        if not (camera.get('record') or {}).get('enabled', everywhere) or camera.get('enabled') is False:
            continue
        for source in (camera.get('ffmpeg') or {}).get('inputs') or []:
            if 'record' in (source.get('roles') or []):
                try:
                    lines.append(f"{name} {str(source['path']).format(**variables)}")
                except (KeyError, IndexError, ValueError) as error:
                    log(f'recorder: camera {name}: its record path cannot be filled in ({error!r})')
                break
    lines += detect_lines(config, variables)
    spool, share_spool = RECORDER_SPOOL, None
    remote = share_of(RECORDINGS_DIR)
    if remote and os.environ.get('PRISM_RECORDER_SHARE_SPOOL') != '0':
        # The recordings are on a share: the recorder writes there, and keeping a segment
        # is a rename on the share instead of a copy from the store through linuxd.
        spool = os.path.join(RECORDINGS_DIR, SHARE_SPOOL_NAME)
        share_spool = f'share://{remote.lstrip("/")}/{SHARE_SPOOL_NAME}'
    os.makedirs(spool, exist_ok=True)
    descriptor = os.open(RECORDER_CONF + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as out:
        # The stamp tells the recorder this file is this start's (it starts when we do).
        out.write(f'# written {int(time.time())}\n' + (f'spool {share_spool}\n' if share_spool else '') + ''.join(line + '\n' for line in lines))
    os.replace(RECORDER_CONF + '.new', RECORDER_CONF)
    os.environ['PRISM_RECORDER_SPOOL'] = spool
    log(f'recorder: {len(lines)} camera(s) recorded natively; Frigate takes segments from {spool}')


def detect_lines(config, variables):
    """`detect <camera> <width> <height> <fps> <url>` lines for the recorder: the detect
    streams it decodes on the card for Frigate, when /config/prism.env says
    PRISM_RECORDER_DECODE=1 and the card decodes here (PRISM_GPU_DECODE). Frigate's reader
    for those cameras (frigate/prism_decode.py) then takes the recorder's pictures, and
    falls back to reading the stream with FFmpeg by itself when none come. Only cameras
    whose detect input is the camera itself over RTSP and whose detect size is configured:
    a stream from this workload's own go2rtc, or a size Frigate would have to probe for,
    stays with FFmpeg."""
    os.environ.pop('PRISM_RECORDER_DECODE_CAMERAS', None)
    if os.environ.get('PRISM_RECORDER_DECODE') != '1' or os.environ.get('PRISM_GPU_DECODE') != '1':
        return []
    everywhere = config.get('detect') or {}
    lines, names = [], []
    for name, camera in (config.get('cameras') or {}).items():
        camera = camera or {}
        detect = {**everywhere, **(camera.get('detect') or {})}
        if camera.get('enabled') is False or detect.get('enabled') is False or not all(c.isalnum() or c in '_-.' for c in name):
            continue
        try:
            width, height, fps = int(detect['width']), int(detect['height']), int(detect.get('fps', 5))
        except (KeyError, TypeError, ValueError):
            continue
        if width <= 0 or height <= 0 or width % 2 or height % 2 or fps <= 0:
            continue
        for source in (camera.get('ffmpeg') or {}).get('inputs') or []:
            if 'detect' not in (source.get('roles') or []):
                continue
            try:
                url = str(source['path']).format(**variables)
            except (KeyError, IndexError, ValueError):
                break
            host = url.split('://', 1)[-1].split('/', 1)[0].rsplit('@', 1)[-1].split(':', 1)[0]
            if url.startswith('rtsp://') and host not in ('127.0.0.1', 'localhost') and ' ' not in url:
                lines.append(f'detect {name} {width} {height} {fps} {url}')
                names.append(name)
            break
    if names:
        os.environ['PRISM_RECORDER_DECODE_CAMERAS'] = ','.join(names)
        log(f'recorder: it decodes the detect stream of {len(names)} camera(s) on the GPU for Frigate: {" ".join(names)}')
    return lines


RECORDINGS_DIR = '/media/frigate/recordings'
SHARE_SPOOL_NAME = '.prism-spool'


def share_of(path):
    """The share (`//server/share/dir`) mounted at `path`, from /proc/self/mounts; None if
    it is not a share mount."""
    try:
        with open('/proc/self/mounts', encoding='utf-8') as mounts:
            for line in mounts:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == path and fields[2] == 'cifs':
                    return fields[0].replace('\\040', ' ')
    except OSError:
        pass
    return None


def prepare_gpu_decode():
    """GPU video decode for the detect streams (frigate/prism_decode.py), where the node
    offers it to this workload: one session is opened and closed to find out. PRISM_GPU_DECODE=0
    in /config/prism.env keeps FFmpeg decoding; without the service nothing changes."""
    if os.environ.get('PRISM_GPU_DECODE') == '0':
        return
    os.environ['PRISM_GPU_DECODE'] = '0'
    try:
        sys.path.insert(0, '/opt/frigate/frigate')
        import prism_decode
        prism_decode.Decoder(2, 2).close()
    except Exception as error:
        log(f'detect streams are decoded by FFmpeg: {error}')
        return
    finally:
        sys.path.remove('/opt/frigate/frigate')
    os.environ['PRISM_GPU_DECODE'] = '1'
    log("detect streams are decoded on the node's GPU")


# The launcher's exit status when it ends the workload because Frigate keeps no recording
# (EX_TEMPFAIL): procd starts the workload again.
STALLED_STATUS = 75


def end_leftovers(keep):
    """Ends (SIGKILL) every process of this workload but this launcher and the processes
    `keep` (pids) with their descendants. Returns how many."""
    parents = {}
    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue
        try:
            with open(f'/proc/{name}/stat', encoding='utf-8', errors='replace') as stat:
                text = stat.read()
            # PrismOS shows the workload's first process (this launcher) as /proc/1 too,
            # as a container's init: only an entry whose own pid matches its name counts
            # (kill(1) would end this launcher).
            if int(text.split(' ', 1)[0]) != int(name):
                continue
            parents[int(name)] = int(text.rsplit(')', 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            pass
    kept = set(keep)

    def spared(pid):
        # This launcher itself; not its other descendants: what an ended Frigate leaves
        # may have become this process's children.
        if pid == os.getpid():
            return True
        seen = set()
        while pid in parents and pid not in seen:
            if pid in kept:
                return True
            seen.add(pid)
            pid = parents[pid]
        return pid in kept

    ended = 0
    for pid in parents:
        if not spared(pid):
            try:
                os.kill(pid, signal.SIGKILL)
                ended += 1
            except OSError:
                pass
    return ended


class SpoolWatch:
    """Notices that Frigate has stopped keeping the native recorder's segments. Frigate
    takes each segment out of the spool within seconds; when it does not, the recorder
    trims the spool and the recordings are lost with nothing said (VM 136, 2026-11-17:
    one camera's frame memory was gone, a Frigate thread ended, and no recording was kept
    for two and a half days while everything looked up). Stalled: for STALL_SECONDS every
    camera with segments in the spool has had SPOOL_BACKLOG or more waiting, and there are
    at least two such cameras (one camera alone is its own detect stream being down, which
    a restart does not mend). Not judged in the first GRACE_SECONDS of a start."""
    STALL_SECONDS, GRACE_SECONDS, SPOOL_BACKLOG, EVERY = 300, 300, 4, 30

    def __init__(self):
        self.spool = os.environ.get('PRISM_RECORDER_SPOOL')
        self.started = self.checked = time.monotonic()
        self.behind_since = None

    def stalled(self):
        now = time.monotonic()
        if not self.spool or os.environ.get('PRISM_RECORDER_WATCH') == '0' or now - self.checked < self.EVERY:
            return False
        self.checked = now
        waiting = {}
        try:
            for name in os.listdir(self.spool):
                if name.endswith('.mp4') and '@' in name:
                    camera = name.split('@', 1)[0]
                    waiting[camera] = waiting.get(camera, 0) + 1
        except OSError:
            return False  # the share is away: not Frigate's doing
        behind = len(waiting) >= 2 and min(waiting.values()) >= self.SPOOL_BACKLOG
        if not behind or now - self.started < self.GRACE_SECONDS:
            self.behind_since = None
            return False
        if self.behind_since is None:
            self.behind_since = now
            return False
        if now - self.behind_since < self.STALL_SECONDS:
            return False
        log(f'recorder: Frigate has kept no segment of {len(waiting)} camera(s) for {now - self.behind_since:.0f}s '
            f'({sum(waiting.values())} waiting in {self.spool})')
        return True


class ApiWatch:
    """Notices that nobody can reach Frigate any more while it runs: its API through nginx
    on 127.0.0.1:5000 has not answered for DEAD_SECONDS. Connections, loopback ones too,
    go through the network service; when that service is restarted after a fault, the
    programs' listening sockets belong to the one that ended and every accept fails
    (VM 136, 2026-12-12: Frigate's API and nginx turned EINVAL accepts into busy loops for
    eleven hours while recording went on, and the web UI was gone). Only a fresh workload
    listens again, so the launcher then ends it for the machine to start it afresh. Not
    judged until the API has answered once since the start (Frigate takes a minute or two)."""
    URL, EVERY, DEAD_SECONDS, TIMEOUT = 'http://127.0.0.1:5000/api/version', 30, 180, 10

    def __init__(self):
        self.checked = time.monotonic()
        self.answered = None  # time of the last answer; None until the first

    def dead(self):
        import urllib.request
        now = time.monotonic()
        if os.environ.get('PRISM_API_WATCH') == '0' or now - self.checked < self.EVERY:
            return False
        self.checked = now
        try:
            # No proxy from the environment: this asks the workload's own nginx.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(self.URL, timeout=self.TIMEOUT) as answer:
                answer.read(64)
            self.answered = time.monotonic()
            return False
        except Exception as error:  # refused, reset, timed out, or an HTTP error
            code = getattr(error, 'code', None)
            if code is not None and code < 500:
                self.answered = time.monotonic()  # Frigate answered (a refusal is an answer)
                return False
            # A 5xx is nginx saying Frigate's API is gone behind it (Frigate stuck in its
            # own shutdown after the restart button: VM 136, 2026-12-18), not an answer.
            if self.answered is None or now - self.answered < self.DEAD_SECONDS:
                return False
            log(f'Frigate\'s API has not answered for {now - self.answered:.0f}s ({error!r}); '
                'ending the workload for the machine to start it afresh')
            return True


def main():
    # The seed may carry /config/prism.env: it must be in place before the environment is read.
    seed_config()
    prepare_environment()
    prepare_gpu_decode()
    config = {}
    try:
        config = frigate_config()
    except Exception as error:  # a broken config is Frigate's to report
        log(f'configuration not readable here ({error!r}); Frigate validates it')
    try:
        prepare_recorder(config, 'recorder' in sys.argv[1:] or os.environ.get('PRISM_RECORDER') == '1')
    except OSError as error:
        log(f'recorder configuration failed: {error}')
    try:
        render_nginx(config)
    except OSError as error:
        log(f'nginx configuration failed: {error}')
    try:
        point_logs_api()
    except OSError as error:
        log(f"Frigate's Logs page stays without logs: {error}")
    go2rtc_binary = GO2RTC
    if os.access(os.path.join(CONFIG_DIR, 'go2rtc'), os.X_OK):
        go2rtc_binary = os.path.join(CONFIG_DIR, 'go2rtc')
        log(f'using the go2rtc binary from {go2rtc_binary}')
    run_go2rtc_config()

    Echo().start()
    children = [
        Child('go2rtc', [go2rtc_binary, f'-config={GO2RTC_CONFIG}']),
        Child('nginx', [NGINX]),
        Child('frigate', [PYTHON, '-u', '-m', 'frigate'], cwd='/opt/frigate', restart=False),
    ]
    stopping = {'flag': False}

    def on_signal(signum, _frame):
        stopping['flag'] = True
        log(f'signal {signum}: stopping Frigate')
        children[2].stop(signal.SIGTERM)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    for child in children:
        child.start()
        time.sleep(0.5)

    status = 0
    watch = SpoolWatch()
    api = ApiWatch()
    restarts = []
    while True:
        time.sleep(1)
        frigate = children[2]
        code = frigate.poll()
        if code is None and not stopping['flag'] and api.dead():
            status = STALLED_STATUS
            frigate.stop(signal.SIGTERM)
            deadline = time.monotonic() + 30
            while frigate.poll() is None and time.monotonic() < deadline:
                time.sleep(0.5)
            frigate.stop(signal.SIGKILL)
            break
        if code is None and not stopping['flag'] and watch.stalled():
            # Frigate runs but keeps no recording: started again, with everything it left.
            # Its children outlive it (they held its sockets and frame memory, and a new
            # Frigate beside them kept nothing either: VM 136, 2026-11-22, sixteen restarts,
            # each leaving some 35 processes, until the workload's memory budget was used
            # up), so every process that is not this launcher, go2rtc or nginx is ended
            # first. If that does not help either, the workload ends and the machine starts
            # it afresh (it keeps one instance running).
            restarts.append(time.monotonic())
            restarts[:] = [t for t in restarts if time.monotonic() - t < 3600]
            if len(restarts) > 3:
                log('recorder: three restarts of Frigate in an hour did not help; ending the workload for the machine to start it afresh')
                status = STALLED_STATUS
                frigate.stop(signal.SIGKILL)
                break
            frigate.stop(signal.SIGTERM)
            deadline = time.monotonic() + 30
            while frigate.poll() is None and time.monotonic() < deadline:
                time.sleep(0.5)
            frigate.stop(signal.SIGKILL)
            ended = end_leftovers([child.process.pid for child in children[:2] if child.process is not None])
            log(f'recorder: restarting Frigate ({ended} process(es) it left were ended)')
            time.sleep(2)
            frigate.start()
            watch = SpoolWatch()
            api = ApiWatch()
            continue
        if code is not None:
            status = code
            log(f'frigate ended with status {code}')
            break
        for child in children[:2]:
            code = child.poll()
            if code is None or stopping['flag']:
                continue
            uptime = time.monotonic() - child.started
            child.failures = 0 if uptime > 60 else child.failures + 1
            delay = min(5 * (child.failures + 1), 30)
            log(f'{child.name} ended with status {code} after {uptime:.0f}s; restarting in {delay}s')
            time.sleep(delay)
            if child.name == 'go2rtc':
                run_go2rtc_config()
            child.start()

    for child in children[:2]:
        child.stop(signal.SIGTERM)
    deadline = time.monotonic() + 15
    for child in children[:2]:
        while child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.2)
        child.stop(signal.SIGKILL)
    # Whatever Frigate left (its camera, detector and recording processes): the workload
    # ends only when every process of it has, and procd starts it afresh only then (after
    # the API watch ended a Frigate stuck in its shutdown, VM 136 2026-12-18, they kept the
    # workload half there with nothing listening).
    ended = end_leftovers([])
    if ended:
        log(f'ended {ended} process(es) Frigate left')
    sys.exit(status if status >= 0 else 128 - status)


if __name__ == '__main__':
    main()
