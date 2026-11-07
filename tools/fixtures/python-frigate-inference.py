"""Real upstream CPU detector/model on a blank frame; no camera/network dependency."""
import os
import sys
sys.path.insert(0, '/opt/probe')
os.environ['OPENBLAS_NUM_THREADS'] = '1'
os.environ['OMP_NUM_THREADS'] = '1'
import numpy as np
from frigate.detectors.detector_config import ModelConfig
from frigate.detectors.plugins.cpu_tfl import CpuDetectorConfig, CpuTfl

model = ModelConfig(path='/cpu_model.tflite')
detector = CpuTfl(CpuDetectorConfig(type='cpu', num_threads=1, model=model))
details = detector.tensor_input_details[0]
assert list(details['shape']) == [1, 320, 320, 3] and details['dtype'] == np.uint8
frame = np.zeros(details['shape'], details['dtype'])
for _ in range(2):
    result = detector.detect_raw(frame)
    assert result.shape == (20, 6) and result.dtype == np.float32
    assert np.isfinite(result).all()
    assert ((result[:, 1] >= 0) & (result[:, 1] <= 1)).all()
print('python-probe: upstream Frigate CPU TFLite inference OK', flush=True)
