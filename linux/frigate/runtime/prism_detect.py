"""The PrismOS object detection service from a Linux program (docs/frigate-gpu.md).

Installed as frigate.prism_detect in the native runtime. The program's manifest asks for
the `gpu-detect` service and its owner needs `policy allow use service:gpu-detect`; then
one system call takes a camera frame and returns the model's output tensor, computed on
the node's GPU by `detectd`. No GPU library, device node or driver interface is involved.
"""
import ctypes
import errno
import os

import numpy as np

SYSCALL = 0x50524701
INFO = 0
RUN = 1
INFO_WORDS = 11


class DetectUnavailable(RuntimeError):
    pass


def _libc_syscall():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    def call(operation, *args):
        result = libc.syscall(ctypes.c_long(SYSCALL), ctypes.c_long(operation), *(ctypes.c_void_p(a) for a in args))
        return -ctypes.get_errno() if result < 0 else result

    return call


class NativeModel:
    """The service's one model, with the two methods of an ONNX Runtime session that
    upstream's detector code uses, so its post-processing runs unchanged."""

    def __init__(self, syscall=None):
        self._syscall = syscall or _libc_syscall()
        words = (ctypes.c_uint64 * INFO_WORDS)()
        result = self._syscall(INFO, ctypes.addressof(words), ctypes.sizeof(words))
        if result < 0:
            reason = {
                errno.EACCES: 'this workload has no `gpu-detect` grant',
                errno.ENODEV: 'the node has no GPU, or no model tagged `model onnx detector` is in the store',
                errno.ENOSYS: 'this system has no detection service',
            }.get(-result, os.strerror(-result))
            raise DetectUnavailable(f'native GPU detection is unavailable: {reason}')
        version, frame_bytes, output_bytes = words[0], words[1], words[2]
        _, self.channels, self.height, self.width = (int(w) for w in words[3:7])
        self.output_shape = tuple(int(w) for w in words[7:11] if w)
        if version != 1 or frame_bytes != self.height * self.width * self.channels or output_bytes != 4 * int(np.prod(self.output_shape)):
            raise DetectUnavailable('the detection service describes a model this plugin does not understand')
        self._frame = np.zeros((self.height, self.width, self.channels), np.uint8)
        self._output = np.zeros(self.output_shape, np.float32)
        self.gpu_us = 0

    def frame(self, tensor):
        """A Frigate input tensor as the [H, W, C] bytes the service takes."""
        tensor = np.asarray(tensor)
        if tensor.ndim == 4 and tensor.shape[0] == 1:
            tensor = tensor[0]
        if tensor.shape == (self.channels, self.height, self.width):
            tensor = tensor.transpose(1, 2, 0)
        if tensor.shape != self._frame.shape:
            raise ValueError(f'detector input {tensor.shape} does not match the model ({self.height}, {self.width}, {self.channels})')
        if tensor.dtype == np.uint8:
            return np.ascontiguousarray(tensor)
        # A normalised float tensor (input_dtype: float): back to the bytes it came from.
        return np.ascontiguousarray(np.clip(np.rint(tensor * 255.0), 0, 255).astype(np.uint8))

    def get_inputs(self):
        return [type('Input', (), {'name': 'images'})()]

    def run(self, _outputs, feeds):
        (tensor,) = feeds.values()
        np.copyto(self._frame, self.frame(tensor))
        result = self._syscall(RUN, self._frame.ctypes.data, self._frame.nbytes, self._output.ctypes.data, self._output.nbytes)
        if result < 0:
            raise DetectUnavailable(f'native GPU detection failed: {os.strerror(-result)}')
        self.gpu_us = result
        return [self._output]
