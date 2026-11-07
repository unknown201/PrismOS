"""Network self-check for the Linux personality: what Frigate's clients do before they talk.

Prints one line per step; never raises. Run with the Frigate rootfs (`run net-check`).
"""
import socket
import sys
import time

MQTT = ('10.20.25.246', 1883)
NAMES = ['deckcam.gs', 'garagecam.gs', 'doorcam.gs', 'doorbell.lan', 'porch.lan', 'api.frigate.video']


def step(name, fn):
    try:
        result = fn()
        print(f'net-check: {name}: OK {result}', flush=True)
        return result
    except Exception as error:  # noqa: BLE001 - every failure is a finding here
        import traceback
        where = ' <- '.join(l.strip() for l in traceback.format_exc().splitlines() if l.strip().startswith('File'))
        print(f'net-check: {name}: FAILED {error!r} [{where}]', flush=True)
        return None


step('resolv.conf', lambda: open('/etc/resolv.conf').read().strip().replace('\n', ' | '))
step('getaddrinfo numeric', lambda: socket.getaddrinfo(MQTT[0], MQTT[1], 0, socket.SOCK_STREAM))
for name in NAMES:
    step(f'getaddrinfo {name}', lambda n=name: sorted({r[4][0] for r in socket.getaddrinfo(n, 554, socket.AF_INET, socket.SOCK_STREAM)}))


def udp_dns():
    server = [l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')][0]
    # A minimal A query for deckcam.gs (id 0x1234, RD).
    name = b''.join(bytes([len(p)]) + p.encode() for p in 'deckcam.gs'.split('.')) + b'\0'
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + name + b'\x00\x01\x00\x01'
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(query, (server, 53))
    data, peer = s.recvfrom(1500)
    s.close()
    return f'{len(data)} bytes from {peer}, id ok {data[:2] == query[:2]}, answers {int.from_bytes(data[6:8], "big")}'


step('udp dns round trip', udp_dns)
step('getaddrinfo api.frigate.video 443 full', lambda: socket.getaddrinfo('api.frigate.video', 443, 0, socket.SOCK_STREAM))
step('getaddrinfo github.com 443 full', lambda: socket.getaddrinfo('github.com', 443))


def https_get():
    import urllib.request
    with urllib.request.urlopen('https://api.frigate.video/', timeout=15) as response:
        return f'HTTP {response.status} {len(response.read())} bytes'


step('https GET api.frigate.video', https_get)


def udp_bound():
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.bind(('0.0.0.0', 0))
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b.bind(('127.0.0.1', 0))
    a.settimeout(5)
    b.sendto(b'ping', ('127.0.0.1', a.getsockname()[1]))
    data, peer = a.recvfrom(100)
    local = a.getsockname()
    a.close(); b.close()
    return f'{data!r} from port {peer[1]}, a={local}'


step('udp loopback bind/sendto/recvfrom', udp_bound)


def tcp_source_bind():
    # What paho-mqtt does: a stream socket bound to ('', 0) before connecting.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 6)
    s.settimeout(10)
    s.bind(('', 0))
    s.connect(MQTT)
    local = s.getsockname()
    s.close()
    return f'connected from {local}'


step('tcp connect with source bind', tcp_source_bind)
step('tcp create_connection', lambda: socket.create_connection(MQTT, timeout=10, source_address=('', 0)).getsockname())


def mqtt_connect():
    import paho.mqtt.client as mqtt
    events = []
    def on_connect(client, userdata, flags, reason, properties=None):
        events.append(f'connected {reason} at {time.monotonic() - started:.0f}s')
        client.subscribe('prism/net-check')
    def on_disconnect(client, userdata, flags, reason, properties=None):
        events.append(f'disconnected {reason} at {time.monotonic() - started:.0f}s')
    def on_message(client, userdata, message):
        events.append(f'message {message.payload!r} at {time.monotonic() - started:.0f}s')
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='prism-net-check')
    client.username_pw_set('mqtt', 'a4ULeg8tf7uQA!?&')
    client.on_connect, client.on_disconnect, client.on_message = on_connect, on_disconnect, on_message
    started = time.monotonic()
    # A short keepalive: the broker drops a client that misses two of them.
    client.connect(MQTT[0], MQTT[1], 10)
    client.loop_start()
    published = False
    while time.monotonic() - started < 45:
        if not published and any(e.startswith('connected') for e in events):
            client.publish('prism/net-check', b'ping from PrismOS')
            published = True
        time.sleep(0.5)
    client.disconnect()
    client.loop_stop()
    return ' | '.join(events) or 'no CONNACK within 45 s'


step('paho mqtt connect', mqtt_connect)
step('tcp rtsp port deckcam.gs', lambda: socket.create_connection(('deckcam.gs', 554), timeout=10).getpeername())
print('net-check: done', flush=True)
sys.exit(0)
