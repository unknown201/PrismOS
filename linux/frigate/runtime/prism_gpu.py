"""GPU requirements shared by the PrismOS detector and hardware qualification.

Installed as frigate.prism_gpu in the native runtime. No simulated GPU providers.
"""
import json

CUDA_PROVIDER = 'CUDAExecutionProvider'


class GpuUnavailable(RuntimeError):
    pass


def create_session(ort, path, device=0, profile_prefix=None):
    if isinstance(device, bool) or not isinstance(device, int) or device < 0:
        raise ValueError('GPU device must be a nonnegative integer')
    if CUDA_PROVIDER not in ort.get_available_providers():
        raise GpuUnavailable('NVIDIA CUDA execution provider is unavailable; GPU detection is required')
    options = ort.SessionOptions()
    # Reject models that would otherwise silently be partitioned onto the CPU.
    options.add_session_config_entry('session.disable_cpu_ep_fallback', '1')
    if profile_prefix:
        options.enable_profiling = True
        options.profile_file_prefix = profile_prefix
    session = ort.InferenceSession(
        path, sess_options=options, providers=[CUDA_PROVIDER],
        provider_options=[{'device_id': str(device), 'arena_extend_strategy': 'kSameAsRequested'}],
    )
    session.disable_fallback()
    active = session.get_providers()
    # ORT implicitly registers CPU even with node fallback disabled. Registration
    # alone is not CPU execution; the option above rejects CPU-assigned graph nodes.
    if not active or active[0] != CUDA_PROVIDER or set(active) - {CUDA_PROVIDER, 'CPUExecutionProvider'}:
        raise GpuUnavailable('ONNX Runtime did not retain the requested CUDA session')
    actual = session.get_provider_options().get(CUDA_PROVIDER, {}).get('device_id')
    if str(actual) != str(device):
        raise GpuUnavailable(f'CUDA session selected device {actual}, expected {device}')
    return session


def verify_profile(events):
    """Require actual GPU kernel execution, not just an advertised provider name."""
    kernels = [e for e in events if e.get('cat') == 'Node' and e.get('name', '').endswith('_kernel_time')]
    if not kernels:
        raise GpuUnavailable('inference profile contains no executed kernels')
    providers = {e.get('args', {}).get('provider') for e in kernels}
    if providers != {CUDA_PROVIDER}:
        raise GpuUnavailable(f'inference ran kernels outside CUDA: {sorted(str(p) for p in providers)}')
    return len(kernels)


def read_profile(path):
    with open(path, encoding='utf-8') as source:
        return verify_profile(json.load(source))


def decode_command(ffmpeg, video, codec, device=0):
    decoder = {'h264': 'h264_cuvid', 'hevc': 'hevc_cuvid'}.get(codec)
    if decoder is None:
        raise ValueError('GPU qualification requires an H.264 or HEVC fixture')
    if isinstance(device, bool) or not isinstance(device, int) or device < 0:
        raise ValueError('GPU device must be a nonnegative integer')
    return [
        ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-xerror',
        '-hwaccel', 'cuda', '-hwaccel_device', str(device), '-hwaccel_output_format', 'cuda',
        '-c:v', decoder, '-gpu', str(device), '-i', video, '-map', '0:v:0', '-an', '-sn', '-dn',
        '-frames:v', '2', '-vf', 'hwdownload,format=nv12',
        '-f', 'framehash', '-hash', 'sha256', 'pipe:1',
    ]


def frame_hashes(output):
    rows = [line.strip().split(',') for line in output.splitlines() if line.strip() and not line.startswith('#')]
    if len(rows) != 2 or any(len(row) != 6 or int(row[4]) <= 0 or len(row[5].strip()) != 64 for row in rows):
        raise GpuUnavailable('FFmpeg did not produce two decoded frame hashes')
    return [(int(row[4]), row[5].strip()) for row in rows]


def encode_command(ffmpeg, video, codec, output, device=0):
    command = decode_command(ffmpeg, video, codec, device)
    # Keep decoded surfaces on the GPU through the hardware encoder.
    command = command[:command.index('-vf')]
    return command + ['-c:v', f'{codec}_nvenc', '-gpu', str(device), '-f', codec, '-y', output]
