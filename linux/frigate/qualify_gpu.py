"""Run inside the native PrismOS Frigate runtime on a GPU-equipped node.

Both NVDEC formats and a CUDA detector must pass. A CPU-only host cannot qualify.
"""
import argparse
import json
import os
import subprocess
import tempfile


def run(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f'{command[0]} failed: {result.stderr[-3000:]}')
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', required=True, help='real ONNX detection model')
    parser.add_argument('--h264', required=True, help='local 8-bit H.264 fixture with at least two frames')
    parser.add_argument('--hevc', required=True, help='local 8-bit HEVC fixture with at least two frames')
    parser.add_argument('--device', type=int, default=0)
    parser.add_argument('--width', type=int, default=320)
    parser.add_argument('--height', type=int, default=320)
    parser.add_argument('--model-type', default='yologeneric', choices=['yologeneric', 'yolox', 'yolonas', 'dfine', 'rfdetr'])
    parser.add_argument('--ffmpeg', default='ffmpeg')
    parser.add_argument('--ffprobe', default='ffprobe')
    args = parser.parse_args()
    if args.device < 0 or args.width <= 0 or args.height <= 0:
        parser.error('device must be nonnegative and dimensions must be positive')

    import numpy as np
    from frigate.detectors.detector_config import ModelConfig
    from frigate.detectors.plugins.prism_nvidia import PrismNvidiaDetector, PrismNvidiaDetectorConfig
    from frigate.prism_gpu import decode_command, encode_command, frame_hashes, read_profile

    with tempfile.TemporaryDirectory(prefix='frigate-gpu-') as directory:
        os.environ['PRISM_FRIGATE_GPU_PROFILE'] = os.path.join(directory, 'onnx')
        model = ModelConfig(path=args.model, width=args.width, height=args.height,
                            input_tensor='nchw', input_pixel_format='rgb', input_dtype='float_denorm',
                            model_type=args.model_type)
        detector = PrismNvidiaDetector(PrismNvidiaDetectorConfig(type='prism_nvidia', device=args.device, model=model))
        frame = np.zeros((1, 3, args.height, args.width), np.float32)
        for _ in range(3):
            detections = detector.detect_raw(frame)
            if detections.shape != (20, 6) or not np.isfinite(detections).all():
                raise RuntimeError('GPU detector returned invalid detections')
        kernels = read_profile(detector.model.end_profiling())

        decoded = {}
        encoded = {}
        for codec, path in [('h264', args.h264), ('hevc', args.hevc)]:
            info = json.loads(run([args.ffprobe, '-v', 'error', '-select_streams', 'v:0',
                                   '-show_entries', 'stream=codec_name,pix_fmt', '-of', 'json', path]))
            stream = info['streams'][0]
            if stream['codec_name'] != codec or stream['pix_fmt'] not in ('yuv420p', 'yuvj420p', 'nv12'):
                raise RuntimeError(f'{codec} qualification fixture must be an 8-bit 4:2:0 stream')
            command = decode_command(args.ffmpeg, path, codec, args.device)
            gpu_hashes = frame_hashes(run(command))
            # A CPU reference checks decoded pixels; it is never a production fallback.
            cpu = [args.ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-xerror',
                   '-c:v', codec, '-i', path, '-map', '0:v:0', '-an', '-sn', '-dn',
                   '-frames:v', '2', '-vf', 'format=nv12', '-f', 'framehash', '-hash', 'sha256', 'pipe:1']
            if frame_hashes(run(cpu)) != gpu_hashes:
                raise RuntimeError(f'{codec} NVDEC output differs from the CPU reference')
            decoded[codec] = 2
            output = os.path.join(directory, f'encoded.{codec}')
            # FFmpeg's HEVC encoder is named hevc_nvenc; its raw muxer is hevc.
            run(encode_command(args.ffmpeg, path, codec, output, args.device))
            metadata = json.loads(run([args.ffprobe, '-v', 'error', '-select_streams', 'v:0', '-count_frames',
                                       '-show_entries', 'stream=codec_name,nb_read_frames', '-of', 'json', output]))
            stream = metadata['streams'][0]
            if stream['codec_name'] != codec or int(stream['nb_read_frames']) != 2:
                raise RuntimeError(f'{codec} NVENC did not produce two encoded frames')
            encoded[codec] = 2
        print(json.dumps({'gpu_qualified': True, 'device': args.device, 'cuda_kernels': kernels,
                          'nvdec_frames': decoded, 'nvenc_frames': encoded}, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        raise SystemExit(f'GPU qualification failed: {exc}') from exc
