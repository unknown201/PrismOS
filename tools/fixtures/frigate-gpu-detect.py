"""Frigate's `prism_native` detector on the node's GPU, inside the Frigate runtime, without
cameras: `run frigate-gpu-check -B /gpu-detect.py [frame url]` (docs/frigate-gpu.md).

A 320x320 RGB frame (raw bytes; the default is a photo of a bus and people on the package
host) goes through the detector plugin exactly as Frigate's detector process calls it,
`detect_raw` on a [1, H, W, 3] byte tensor, then through the same plugin on its CPU
fallback. The two detection lists must agree, and the time per call is printed for both.
"""
import sys
import time
import urllib.request

import numpy as np

sys.path.insert(0, '/opt/frigate')
from frigate.detectors.detector_config import ModelConfig
from frigate.detectors.plugins.prism_native import PrismNativeDetector, PrismNativeDetectorConfig
from frigate.prism_detect import NativeModel

FRAME = sys.argv[1] if len(sys.argv) > 1 else 'http://10.20.25.101/models/detect-test-320.rgb'
MODEL = next(p for p in ('/config/model_cache/yolov9-s-320.onnx', '/opt/prism/seed/config/model_cache/yolov9-s-320.onnx') if __import__('os').path.exists(p))


def say(text):
    print('gpu-detect: ' + text, flush=True)


def timed(detector, frame, runs):
    best, total = 1e9, 0.0
    for _ in range(runs):
        t0 = time.perf_counter()
        result = detector.detect_raw(frame)
        took = (time.perf_counter() - t0) * 1000
        best, total = min(best, took), total + took
    return result, total / runs, best


def main():
    with urllib.request.urlopen(FRAME, timeout=30) as response:
        frame = np.frombuffer(response.read(), np.uint8).reshape(1, 320, 320, 3)
    model = ModelConfig(path=MODEL, width=320, height=320, input_tensor='nhwc', input_pixel_format='rgb',
                        input_dtype='int', model_type='yolo-generic')
    config = PrismNativeDetectorConfig(type='prism_native', model=model)
    gpu = PrismNativeDetector(config)
    if not isinstance(gpu.model, NativeModel):
        say('FAILED: the plugin fell back to the CPU at start (see the warning above)')
        return 1
    found, gpu_ms, gpu_best = timed(gpu, frame, 200)
    say(f'GPU: {gpu_ms:.2f} ms per detect_raw (best {gpu_best:.2f}; {gpu.model.gpu_us / 1000:.2f} ms of it on the card), {int((found[:, 1] > 0.5).sum())} detections over 0.5')
    cpu = PrismNativeDetector(config)
    cpu.use_cpu('comparison')
    expected, cpu_ms, cpu_best = timed(cpu, frame, 30)
    say(f'CPU fallback (ONNX Runtime): {cpu_ms:.2f} ms per detect_raw (best {cpu_best:.2f})')
    for row in found[found[:, 1] > 0.5]:
        say(f'  class {int(row[0])} score {row[1]:.3f} box {np.round(row[2:], 3).tolist()}')
    strong = expected[:, 1] > 0.3
    same = (found[strong, 0] == expected[strong, 0]).all() and np.abs(found[strong, 1:] - expected[strong, 1:]).max() < 0.01
    if not same or found.shape != expected.shape or not strong.any():
        say(f'FAILED: detections differ from the CPU\'s (largest difference {np.abs(found - expected).max():.4f})')
        return 1
    say(f'OK: {int(strong.sum())} detections agree with the CPU\'s to within 0.01; GPU {cpu_ms / gpu_ms:.1f}x faster per call')
    return 0


if __name__ == '__main__':
    sys.exit(main())
