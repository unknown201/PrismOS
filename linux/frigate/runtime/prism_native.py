"""Frigate detector plugin: the node's GPU through the PrismOS detection service, with
ONNX Runtime on the CPU as the fallback (docs/frigate-gpu.md).

    detectors:
      gpu:
        type: prism_native
    model:
      path: /config/model_cache/yolov9-s-320.onnx   # the same model, for the fallback
      model_type: yolo-generic
      input_tensor: nhwc
      input_dtype: int
      width: 320
      height: 320

The model the GPU runs is the machine's (`model onnx detector` in the store), not this
file; the plugin refuses to start when their sizes differ.
"""
import logging
import time
from typing import Literal

from pydantic import Field

from frigate.detectors.detection_api import DetectionApi
from frigate.detectors.detector_config import BaseDetectorConfig
from frigate.prism_detect import DetectUnavailable, NativeModel

logger = logging.getLogger(__name__)

DETECTOR_KEY = 'prism_native'


class PrismNativeDetectorConfig(BaseDetectorConfig):
    type: Literal['prism_native']
    fallback: bool = Field(default=True, title='Use ONNX Runtime on the CPU when the GPU service is unavailable')


class CpuModel:
    """ONNX Runtime on the CPU behind the same input the GPU service takes."""

    def __init__(self, path, nchw_float):
        import onnxruntime as ort
        self.session = ort.InferenceSession(path, providers=['CPUExecutionProvider'])
        self.nchw_float = nchw_float

    def get_inputs(self):
        return self.session.get_inputs()

    def run(self, outputs, feeds):
        import numpy as np
        (name, tensor), = feeds.items()
        if self.nchw_float and tensor.dtype == np.uint8:
            # The configuration feeds bytes ([1, H, W, C]) for the GPU; the file wants
            # normalised [1, C, H, W].
            tensor = np.ascontiguousarray(tensor.transpose(0, 3, 1, 2), dtype=np.float32) / 255.0
        return self.session.run(outputs, {name: tensor})


class PrismNativeDetector(DetectionApi):
    type_key = DETECTOR_KEY

    def __init__(self, detector_config: PrismNativeDetectorConfig):
        super().__init__(detector_config)
        self.fallback = detector_config.fallback
        self.total_ms = 0.0
        self.model_path = detector_config.model.path
        self.onnx_model_type = detector_config.model.model_type
        self.onnx_model_px = detector_config.model.input_pixel_format
        self.onnx_model_shape = detector_config.model.input_tensor
        self.width = detector_config.model.width
        self.height = detector_config.model.height
        try:
            self.model = NativeModel()
            if (self.model.width, self.model.height) != (self.width, self.height):
                raise DetectUnavailable(f'the GPU model is {self.model.width}x{self.model.height}, the configuration says {self.width}x{self.height}')
            # One frame through the service now: Frigate's inference time is a slow average
            # that started at the first call, and the first call is the slowest.
            import numpy as np
            self.model.run(None, {'images': np.zeros((1, self.height, self.width, 3), np.uint8)})
            self.model.timings()
            logger.info('prism_native: detecting on the GPU (%dx%d)', self.width, self.height)
        except DetectUnavailable as exc:
            self.use_cpu(exc)

    def use_cpu(self, reason):
        if not self.fallback:
            raise reason
        logger.warning('prism_native: %s; detecting with ONNX Runtime on the CPU', reason)
        self.model = CpuModel(self.model_path, nchw_float=True)

    def detect_raw(self, tensor_input):
        # Upstream's model execution and detection post-processing, on either model.
        from frigate.detectors.plugins.onnx import ONNXDetector
        try:
            started = time.perf_counter()
            result = ONNXDetector.detect_raw(self, tensor_input)
            self.total_ms += (time.perf_counter() - started) * 1000
            if isinstance(self.model, NativeModel) and self.model.calls >= 200:
                calls, prepare, call, card = self.model.timings()
                logger.info('prism_native: %d detections, %.1f ms each: frame %.1f, system call %.1f (card %.1f), the rest %.1f',
                            calls, self.total_ms / calls, prepare, call, card, self.total_ms / calls - prepare - call)
                self.total_ms = 0.0
            return result
        except DetectUnavailable as exc:
            self.use_cpu(exc)
            return ONNXDetector.detect_raw(self, tensor_input)
