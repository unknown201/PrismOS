"""Host policy tests only. These do not certify hardware acceleration."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('prism_gpu', ROOT / 'linux/frigate/runtime/prism_gpu.py')
gpu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gpu)
spec = importlib.util.spec_from_file_location('prism_detect', ROOT / 'linux/frigate/runtime/prism_detect.py')
detect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(detect)


class Options:
    def __init__(self):
        self.entries = {}

    def add_session_config_entry(self, name, value):
        self.entries[name] = value


class Runtime:
    SessionOptions = Options

    def __init__(self, available=None, active=None, device='0'):
        self.available = available if available is not None else [gpu.CUDA_PROVIDER, 'CPUExecutionProvider']
        self.active = active if active is not None else [gpu.CUDA_PROVIDER, 'CPUExecutionProvider']
        self.device = device
        self.created = False
        self.fallback = True

    def get_available_providers(self):
        return self.available

    def InferenceSession(self, path, **kwargs):
        self.created = True
        self.arguments = kwargs
        return self

    def disable_fallback(self):
        self.fallback = False

    def get_providers(self):
        return self.active

    def get_provider_options(self):
        return {gpu.CUDA_PROVIDER: {'device_id': self.device}}


def event(provider):
    return {'cat': 'Node', 'name': 'Conv_kernel_time', 'args': {'provider': provider}}


class GpuPolicyTests(unittest.TestCase):
    def test_cpu_only_runtime_is_rejected_before_model_load(self):
        runtime = Runtime(available=['CPUExecutionProvider'])
        with self.assertRaises(gpu.GpuUnavailable):
            gpu.create_session(runtime, 'model.onnx')
        self.assertFalse(runtime.created)

    def test_session_options_disable_both_fallback_paths(self):
        runtime = Runtime(device='2')
        gpu.create_session(runtime, 'model.onnx', device=2, profile_prefix='/tmp/test')
        self.assertFalse(runtime.fallback)
        options = runtime.arguments['sess_options']
        self.assertEqual(options.entries['session.disable_cpu_ep_fallback'], '1')
        self.assertTrue(options.enable_profiling)
        self.assertEqual(runtime.arguments['providers'], [gpu.CUDA_PROVIDER])
        self.assertEqual(runtime.arguments['provider_options'][0]['device_id'], '2')

    def test_constructor_fallback_and_wrong_device_are_rejected(self):
        for runtime in (Runtime(active=['CPUExecutionProvider']), Runtime(device='1'), Runtime(active=['OpenVINOExecutionProvider'])):
            with self.subTest(active=runtime.active, device=runtime.device), self.assertRaises(gpu.GpuUnavailable):
                gpu.create_session(runtime, 'model.onnx')

    def test_gpu_initialization_error_is_not_retried_on_cpu(self):
        runtime = Runtime()
        def fail(*args, **kwargs):
            raise RuntimeError('CUDA initialization failed')
        runtime.InferenceSession = fail
        with self.assertRaisesRegex(RuntimeError, 'CUDA initialization failed'):
            gpu.create_session(runtime, 'model.onnx')

    def test_invalid_device_is_rejected(self):
        for device in (-1, True, '0'):
            with self.subTest(device=device), self.assertRaises(ValueError):
                gpu.create_session(Runtime(), 'model.onnx', device)

    def test_profile_requires_real_cuda_kernel_events(self):
        self.assertEqual(gpu.verify_profile([event(gpu.CUDA_PROVIDER)]), 1)
        for events in ([], [event('CPUExecutionProvider')], [event(gpu.CUDA_PROVIDER), event('CPUExecutionProvider')], [event(None)]):
            with self.subTest(events=events), self.assertRaises(gpu.GpuUnavailable):
                gpu.verify_profile(events)

    def test_decode_and_encode_commands_force_hardware_paths(self):
        for codec in ('h264', 'hevc'):
            command = gpu.decode_command('ffmpeg', 'camera clip.mp4', codec, 1)
            self.assertEqual(command[command.index('-c:v') + 1], codec + '_cuvid')
            self.assertEqual(command[command.index('-hwaccel_output_format') + 1], 'cuda')
            self.assertEqual(command[command.index('-gpu') + 1], '1')
            self.assertIn('hwdownload,format=nv12', command)
            encoded = gpu.encode_command('ffmpeg', 'clip.mp4', codec, 'output', 1)
            self.assertIn(codec + '_nvenc', encoded)
            self.assertNotIn('hwdownload,format=nv12', encoded)
            self.assertEqual(encoded[encoded.index('-gpu') + 1], '1')
            self.assertEqual(encoded.count('-gpu'), 2)
        with self.assertRaises(ValueError):
            gpu.decode_command('ffmpeg', 'clip', 'av1')

    def test_incomplete_video_output_cannot_qualify(self):
        row = '0, 0, 0, 1, 1024, ' + 'a' * 64
        self.assertEqual(len(gpu.frame_hashes('# header\n' + row + '\n' + row)), 2)
        with self.assertRaises(gpu.GpuUnavailable):
            gpu.frame_hashes(row)


class NativeDetection(unittest.TestCase):
    """frigate.prism_detect against a stand-in for the system call."""

    def service(self, shape=(1, 3, 4, 6), output=(1, 84, 5), fail=0):
        import ctypes
        calls = []

        def syscall(operation, *args):
            calls.append(operation)
            if fail:
                return -fail
            if operation == detect.INFO:
                words = (ctypes.c_uint64 * detect.INFO_WORDS).from_address(args[0])
                frame = shape[1] * shape[2] * shape[3]
                words[:] = [1, frame, 4 * output[0] * output[1] * output[2], *shape, *output, 0]
                return 0
            frame = (ctypes.c_uint8 * args[1]).from_address(args[0])
            out = (ctypes.c_float * (args[3] // 4)).from_address(args[2])
            # The "model": every output is the sum of the frame's bytes.
            out[:] = [float(sum(frame))] * len(out)
            return 1234

        return syscall, calls

    def test_frame_in_tensor_out(self):
        import numpy as np
        syscall, calls = self.service()
        model = detect.NativeModel(syscall)
        self.assertEqual((model.width, model.height, model.channels, model.output_shape), (6, 4, 3, (1, 84, 5)))
        frame = np.arange(4 * 6 * 3, dtype=np.uint8).reshape(1, 4, 6, 3)
        (out,) = model.run(None, {'images': frame})
        self.assertEqual(out.shape, (1, 84, 5))
        self.assertEqual(float(out[0, 0, 0]), float(frame.sum()))
        self.assertEqual(model.gpu_us, 1234)
        # A normalised [1, C, H, W] tensor is the same frame.
        (again,) = model.run(None, {'images': (frame[0].transpose(2, 0, 1)[None] / 255.0).astype(np.float32)})
        self.assertEqual(float(again[0, 0, 0]), float(frame.sum()))
        self.assertEqual(calls, [detect.INFO, detect.RUN, detect.RUN])
        with self.assertRaises(ValueError):
            model.run(None, {'images': np.zeros((1, 5, 6, 3), np.uint8)})

    def test_unavailable_says_why(self):
        import errno
        for code, text in [(errno.EACCES, 'gpu-detect'), (errno.ENODEV, 'model onnx detector'), (errno.ENOSYS, 'no detection service')]:
            syscall, _ = self.service(fail=code)
            with self.assertRaisesRegex(detect.DetectUnavailable, text):
                detect.NativeModel(syscall)

    def test_a_failed_frame_is_an_error_not_a_result(self):
        import numpy as np
        syscall, _ = self.service()
        model = detect.NativeModel(syscall)
        model._syscall = lambda *args: -5
        with self.assertRaises(detect.DetectUnavailable):
            model.run(None, {'images': np.zeros((1, 4, 6, 3), np.uint8)})


if __name__ == '__main__':
    unittest.main()
