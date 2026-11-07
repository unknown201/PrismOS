"""Qualify Frigate's real native image/config libraries; no camera or inference claim."""
import os
import sys
sys.path.insert(0, '/opt/probe')
# Keep numerical-library workers within the local test guest's CPU budget.
os.environ['OPENBLAS_NUM_THREADS'] = '1'
os.environ['OMP_NUM_THREADS'] = '1'

import numpy as np
assert np.__version__ == '1.26.4'
a = np.array([[1., 2.], [3., 4.]])
assert np.allclose(a @ a, [[7., 10.], [15., 22.]])
assert np.allclose(np.linalg.inv(a) @ a, np.eye(2))
print('python-probe: NumPy arrays BLAS and LAPACK OK', flush=True)

import cv2
assert cv2.__version__ == '4.11.0'
cv2.setNumThreads(1)
frame = np.zeros((32, 48, 3), np.uint8)
frame[8:24, 12:36] = (0, 0, 255)
gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
assert gray.shape == (32, 48) and int(gray[12, 18]) == 76
ok, png = cv2.imencode('.png', frame)
assert ok and np.array_equal(cv2.imdecode(png, cv2.IMREAD_COLOR), frame)
print('python-probe: OpenCV color conversion and PNG codec OK', flush=True)

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from ruamel.yaml import YAML

class Camera(BaseModel):
    model_config = ConfigDict(extra='forbid')
    fps: int = Field(ge=1)
    enabled: bool = False

yaml = YAML()
camera = Camera.model_validate(yaml.load('fps: 5\nenabled: true\n'))
assert camera.model_dump() == {'fps': 5, 'enabled': True}
assert Camera.model_validate_json(camera.model_dump_json()) == camera
try:
    Camera.model_validate({'fps': 0})
    raise AssertionError('invalid fps accepted')
except ValidationError as exc:
    assert exc.errors()[0]['loc'] == ('fps',)
assert Camera.model_json_schema()['properties']['fps']['minimum'] == 1
print('python-probe: Pydantic native validation schema and YAML OK', flush=True)

from frigate.util.image import create_mask
mask = create_mask((32, 48), '0.0,0.0,0.5,0.0,0.5,0.5,0.0,0.5')
assert mask.dtype == np.uint8 and mask.shape == (32, 48)
assert mask[4, 4] == 0 and mask[28, 44] == 255
print('python-probe: upstream Frigate image mask OK', flush=True)

import ctypes
import errno
libc = ctypes.CDLL('libc.so.6', use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.read.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
with open('/readonly-map-test', 'wb') as file:
    file.write(b'A' * 4096)
fd = os.open('/readonly-map-test', os.O_RDWR)
address = libc.mmap(None, 4096, 1, 1, fd, 0)
assert address not in (None, ctypes.c_void_p(-1).value)
assert ctypes.string_at(address, 4) == b'AAAA'
assert libc.mprotect(address, 4096, 3) == -1 and ctypes.get_errno() == errno.EACCES
assert libc.read(fd, address, 1) == -1 and ctypes.get_errno() == errno.EFAULT
for operation in (lambda: os.write(fd, b'B'), lambda: os.ftruncate(fd, 8192), lambda: open('/readonly-map-test', 'wb')):
    try:
        operation()
        raise AssertionError('mapped read-only backing was mutated')
    except OSError as exc:
        assert exc.errno == errno.EBUSY
pid = os.fork()
if pid == 0:
    assert ctypes.string_at(address, 4) == b'AAAA'
    assert libc.mprotect(address, 4096, 3) == -1 and ctypes.get_errno() == errno.EACCES
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert libc.munmap(address, 4096) == 0
assert os.write(fd, b'B') == 1
os.close(fd)
with open('/readonly-map-test', 'rb') as file:
    assert file.read(4) == b'BAAA'
os.unlink('/readonly-map-test')
print('python-probe: read-only file mapping permissions and lifetime OK', flush=True)

from frigate.config import FrigateConfig
empty = {
    'mqtt': {'enabled': False},
    'detectors': {},
    'cameras': {},
    'ffmpeg': {'hwaccel_args': []},
}
config = FrigateConfig.model_validate(empty)
assert not config.mqtt.enabled and config.cameras == {} and config.detectors == {}
assert 'cameras' in FrigateConfig.model_json_schema()['properties']
try:
    FrigateConfig.model_validate({**empty, 'unknown_option': True})
    raise AssertionError('unknown configuration field accepted')
except ValidationError as exc:
    assert any(e['type'] == 'extra_forbidden' for e in exc.errors())
print('python-probe: upstream Frigate no-camera configuration OK', flush=True)

from frigate.detectors.detector_config import ModelConfig
from frigate.detectors.plugins.prism_nvidia import PrismNvidiaDetector, PrismNvidiaDetectorConfig
from frigate.prism_gpu import GpuUnavailable
gpu_config = PrismNvidiaDetectorConfig(type='prism_nvidia', device=0, model=ModelConfig())
try:
    PrismNvidiaDetector(gpu_config)
    raise AssertionError('GPU detector started in the CPU-only compatibility guest')
except GpuUnavailable:
    pass
print('python-probe: GPU detector rejects missing NVIDIA runtime OK', flush=True)
