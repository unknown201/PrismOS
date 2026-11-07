"""Frigate detector plugin: explicit NVIDIA GPU selection with no CPU fallback."""
import os
from typing import Literal

from pydantic import Field

from frigate.detectors.detection_api import DetectionApi
from frigate.detectors.detector_config import BaseDetectorConfig, ModelTypeEnum
from frigate.prism_gpu import GpuUnavailable, create_session

DETECTOR_KEY = 'prism_nvidia'


class PrismNvidiaDetectorConfig(BaseDetectorConfig):
    type: Literal['prism_nvidia']
    device: int = Field(default=0, ge=0, title='NVIDIA GPU ordinal')


class PrismNvidiaDetector(DetectionApi):
    type_key = DETECTOR_KEY

    def __init__(self, detector_config: PrismNvidiaDetectorConfig):
        super().__init__(detector_config)
        try:
            import onnxruntime as ort
        except ImportError as exc:
            raise GpuUnavailable('GPU-enabled ONNX Runtime and its NVIDIA libraries are required') from exc
        self.model = create_session(
            ort, detector_config.model.path, detector_config.device,
            os.environ.get('PRISM_FRIGATE_GPU_PROFILE'),
        )
        self.onnx_model_type = detector_config.model.model_type
        self.onnx_model_px = detector_config.model.input_pixel_format
        self.onnx_model_shape = detector_config.model.input_tensor
        if self.onnx_model_type == ModelTypeEnum.yolox:
            self.calculate_grids_strides()

    def detect_raw(self, tensor_input):
        # Reuse upstream's real model execution and detection postprocessing.
        from frigate.detectors.plugins.onnx import ONNXDetector
        return ONNXDetector.detect_raw(self, tensor_input)
