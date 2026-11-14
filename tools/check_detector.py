"""Check the native detector's plan and kernels against ONNX Runtime on a development GPU.

    cargo run -q -p prism-detect --example plan -- model.onnx out/detect
    python tools/check_detector.py model.onnx out/detect [--image frame.npy] [--time 200]
    python tools/check_detector.py model.onnx out/detect --pattern --reference out/detect/reference.bin

Runs the launch list of `plan.json` with the kernels of gpu/kernels/yolo.cu (compiled by
CuPy for the local card: the same source `cargo xtask cuda` compiles for the RTX 2060),
then compares every named value of the graph with ONNX Runtime on the CPU. This checks
the planner and the kernels' arithmetic. It does not exercise gpud: launches on PrismOS
are checked there: `detect check <model> <reference url>` runs the model on the same
`--pattern` input and compares its output with the `--reference` file written here.

Needs: onnx, onnxruntime, numpy, cupy (with NVRTC for the local driver).
"""
import argparse
import json
import os
import sys
import time

import numpy as np


# The kernels' 64-bit integer parameters (the others are 32-bit), by position.
WIDE = {'conv': (10, 11), 'conv4': (10, 11), 'pool': (8,), 'upsample': (6,)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('model')
    parser.add_argument('plan_dir')
    parser.add_argument('--image', help='.npy float32 input of the model\'s shape (default: seeded noise in 0..1)')
    parser.add_argument('--pattern', action='store_true', help='the fixed input of `detect check` on PrismOS')
    parser.add_argument('--reference', help='write ONNX Runtime\'s output (raw little-endian float32) to this file')
    parser.add_argument('--time', type=int, default=0, help='also time this many inferences')
    parser.add_argument('--profile', type=int, default=0, help='time each launch and list this many of the slowest')
    parser.add_argument('--tolerance', type=float, default=2e-3, help='largest allowed error, relative to the value range')
    parser.add_argument('--kernels', default=os.path.join(os.path.dirname(__file__), '..', 'gpu', 'kernels', 'yolo.cu'))
    args = parser.parse_args()

    import cupy as cp
    import onnx
    import onnxruntime as ort

    with open(os.path.join(args.plan_dir, 'plan.json'), encoding='utf-8') as f:
        plan = json.load(f)
    consts = cp.asarray(np.fromfile(os.path.join(args.plan_dir, 'consts.bin'), dtype=np.float32))
    act = cp.zeros(plan['act_bytes'] // 4, dtype=cp.float32)
    io = cp.zeros(plan['io_bytes'] // 4, dtype=cp.float32)
    regions = {'c': consts, 'a': act, 'i': io}
    with open(args.kernels, encoding='utf-8') as f:
        module = cp.RawModule(code=f.read(), options=('--std=c++14',))
    kernels = {}

    def at(arg):
        region, offset = arg
        assert offset % 4 == 0
        return regions[region][offset // 4:]

    launches = []
    for step in plan['steps']:
        k = kernels.setdefault(step['kernel'], module.get_function(step['kernel']))
        wide = WIDE.get(step['kernel'], ())
        params = tuple(at(a) if isinstance(a, list) else np.uint64(a) if i in wide else np.uint32(a) for i, a in enumerate(step['args']))
        if step['kernel'] == 'image_u8':
            # A float parameter, carried as its bits.
            params = params[:3] + (np.uint32(step['args'][3]).view(np.float32),)
        launches.append((k, (step['grid'],), (plan['block'],), params))

    def value(v):
        """The value as an array of its ONNX shape (a copy when it is stored as an image)."""
        if v['image']:
            # Channels-last, possibly a run of channels of a wider buffer.
            stride, first = v['image']
            _, c, h, w = v['shape']
            index = cp.arange(h * w)[:, None] * stride + first + cp.arange(c)[None, :]
            return at(v['loc'])[index].reshape(h, w, c).transpose(2, 0, 1)[None]
        n = int(np.prod(v['shape']))
        return at(v['loc'])[:n].reshape(v['shape'])

    model = onnx.load(args.model)
    shape = plan['values'][plan['input']]['shape']
    if args.pattern:
        # user/commands/src/detect.rs `pattern`: element i from a multiplicative hash.
        i = np.arange(int(np.prod(shape)), dtype=np.uint32)
        image = (((i * np.uint32(2654435761)) >> np.uint32(8)) & np.uint32(0xFFFF)).astype(np.float32) / np.float32(65535.0)
        image = image.reshape(shape)
    elif args.image:
        image = np.load(args.image).astype(np.float32).reshape(shape)
    else:
        image = np.random.default_rng(1).random(shape, dtype=np.float32)

    if plan['bytes_input']:
        # The plan takes the frame as [H, W, C] bytes; the reference gets the same values.
        frame8 = np.round(image[0].transpose(1, 2, 0) * 255).astype(np.uint8)
        image = (frame8.astype(np.float32) * np.float32(1.0 / 255.0)).transpose(2, 0, 1)[None]

    def run(frame):
        if plan['bytes_input']:
            io.view(cp.uint8)[:frame8.size] = cp.asarray(frame8.reshape(-1))
        else:
            value(plan['values'][plan['input']])[...] = cp.asarray(frame)
        for k, grid, block, params in launches:
            k(grid, block, params)

    run(image)
    # Every named value the plan computes is made an output of the reference.
    names = [v['name'] for v in plan['values']]
    known = {o.name for o in model.graph.output}
    model.graph.output.extend(onnx.ValueInfoProto(name=n) for n in names if n not in known and n != model.graph.input[0].name)
    session = ort.InferenceSession(model.SerializeToString(), providers=['CPUExecutionProvider'])
    wanted = [o.name for o in session.get_outputs()]
    reference = dict(zip(wanted, session.run(wanted, {model.graph.input[0].name: image})))

    if args.reference:
        reference[plan['values'][plan['output']]['name']].astype('<f4').tofile(args.reference)
    worst = (0.0, None)
    failed = 0
    for v in plan['values']:
        ref = reference.get(v['name'])
        if ref is None:
            continue
        got = cp.asnumpy(value(v))
        if list(ref.shape) != v['shape']:
            print(f"SHAPE {v['name']}: plan {v['shape']}, reference {list(ref.shape)}")
            failed += 1
            continue
        scale = max(float(np.abs(ref).max()), 1.0)
        error = float(np.abs(got - ref).max()) / scale
        if not np.isfinite(error) or error > args.tolerance:
            failed += 1
            if failed <= 10:
                print(f"DIFF  {v['name']} {v['shape']}: error {error:.3g} of range {scale:.3g}")
        if error > worst[0]:
            worst = (error, v['name'])
    checked = sum(1 for v in plan['values'] if v['name'] in reference)
    out = plan['values'][plan['output']]
    print(f"{len(launches)} launches; {checked} values compared, {failed} outside {args.tolerance:g}; "
          f"worst {worst[0]:.3g} ({worst[1]}); output {out['name']} {out['shape']}")

    if args.time:
        frame = cp.asarray(image)
        stream = cp.cuda.get_current_stream()
        for _ in range(5):
            run(frame)
        stream.synchronize()
        t0 = time.perf_counter()
        for _ in range(args.time):
            run(frame)
        stream.synchronize()
        ms = (time.perf_counter() - t0) * 1000 / args.time
        print(f"{cp.cuda.runtime.getDeviceCount()} device(s), {cp.cuda.Device().attributes.get('MultiProcessorCount', '?')} SMs: {ms:.2f} ms per inference")
        # Where the time goes, by kernel (each launch synchronised: an upper bound).
        spent = {}
        for k, grid, block, params in launches:
            stream.synchronize()
            t0 = time.perf_counter()
            for _ in range(20):
                k(grid, block, params)
            stream.synchronize()
            spent[k.name] = spent.get(k.name, 0.0) + (time.perf_counter() - t0) * 50
        print('per kernel, ms: ' + ', '.join(f'{n} {t:.2f}' for n, t in sorted(spent.items(), key=lambda x: -x[1])))
    if args.profile:
        # Each launch repeated back to back: launches shorter than the host's cost of
        # queueing one (the floor printed first) are not resolved.
        stream = cp.cuda.get_current_stream()
        rows = []
        for index, (k, grid, block, params) in enumerate(launches):
            stream.synchronize()
            t0 = time.perf_counter()
            for _ in range(100):
                k(grid, block, params)
            stream.synchronize()
            rows.append(((time.perf_counter() - t0) * 1e4, index))
        floor = min(r[0] for r in rows)
        print(f'floor {floor:.1f} us; sum {sum(r[0] for r in rows) / 1000:.2f} ms; above the floor {sum(r[0] - floor for r in rows) / 1000:.2f} ms')
        for us, index in sorted(rows, reverse=True)[:args.profile]:
            step = plan['steps'][index]
            ints = [a for a in step['args'] if not isinstance(a, list)]
            note = ''
            if step['kernel'] in ('conv', 'conv4'):
                icg, ih, iw, oc, oh, ow, cfg, strides = ints
                macs = oc * oh * ow * icg * (cfg & 0xff) ** 2
                ints = ints[:6] + [f'k{cfg & 0xff} s{cfg >> 8 & 0xff} split{1 << (cfg >> 32 & 0xff)} vec{cfg >> 40 & 0xff} g{cfg >> 48}']
                note = f'  {macs / 1e6:.1f} M MAC, {macs / us / 1e3:.0f} G MAC/s'
            print(f"{us:8.1f} us  #{index} {step['kernel']} {ints}{note}")
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
