//! The planner on small models written here in ONNX's wire format: what it fuses and
//! places, that every launch stays inside the plan's regions, and that malformed files are
//! refused without a panic.

use prism_detect::onnx;
use prism_detect::plan::{self, Arg, Kernel, Loc, Plan};

// A protobuf writer for the handful of ONNX messages the tests need.
fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}
fn bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    varint(out, (field as u64) << 3 | 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}
fn int(out: &mut Vec<u8>, field: u32, v: i64) {
    varint(out, (field as u64) << 3);
    varint(out, v as u64);
}

enum A<'a> {
    I(i64),
    Is(&'a [i64]),
    S(&'a str),
}

fn node(op: &str, inputs: &[&str], outputs: &[&str], attrs: &[(&str, A)]) -> Vec<u8> {
    let mut n = Vec::new();
    for i in inputs {
        bytes(&mut n, 1, i.as_bytes());
    }
    for o in outputs {
        bytes(&mut n, 2, o.as_bytes());
    }
    bytes(&mut n, 4, op.as_bytes());
    for (name, value) in attrs {
        let mut a = Vec::new();
        bytes(&mut a, 1, name.as_bytes());
        match value {
            A::I(v) => {
                int(&mut a, 3, *v);
                int(&mut a, 20, 2);
            }
            A::Is(v) => {
                for x in *v {
                    int(&mut a, 8, *x);
                }
                int(&mut a, 20, 7);
            }
            A::S(s) => {
                bytes(&mut a, 4, s.as_bytes());
                int(&mut a, 20, 3);
            }
        }
        bytes(&mut n, 5, &a);
    }
    n
}

fn floats(name: &str, dims: &[i64], f: impl Fn(usize) -> f32) -> Vec<u8> {
    let mut t = Vec::new();
    for d in dims {
        int(&mut t, 1, *d);
    }
    int(&mut t, 2, 1);
    bytes(&mut t, 8, name.as_bytes());
    let raw: Vec<u8> = (0..dims.iter().product::<i64>() as usize).flat_map(|i| f(i).to_le_bytes()).collect();
    bytes(&mut t, 9, &raw);
    t
}

fn info(name: &str, dims: &[i64]) -> Vec<u8> {
    let mut shape = Vec::new();
    for d in dims {
        let mut dim = Vec::new();
        int(&mut dim, 1, *d);
        bytes(&mut shape, 1, &dim);
    }
    let mut tensor = Vec::new();
    int(&mut tensor, 1, 1);
    bytes(&mut tensor, 2, &shape);
    let mut ty = Vec::new();
    bytes(&mut ty, 1, &tensor);
    let mut v = Vec::new();
    bytes(&mut v, 1, name.as_bytes());
    bytes(&mut v, 2, &ty);
    v
}

fn model(nodes: &[Vec<u8>], initializers: &[Vec<u8>], input: (&str, &[i64]), output: &str) -> Vec<u8> {
    let mut g = Vec::new();
    for n in nodes {
        bytes(&mut g, 1, n);
    }
    for t in initializers {
        bytes(&mut g, 5, t);
    }
    bytes(&mut g, 11, &info(input.0, input.1));
    bytes(&mut g, 12, &info(output, &[]));
    let mut m = Vec::new();
    bytes(&mut m, 7, &g);
    m
}

fn conv(name: &str, input: &str, output: &str, k: i64) -> Vec<u8> {
    let w = format!("{name}.w");
    let b = format!("{name}.b");
    node("Conv", &[input, &w, &b], &[output], &[("kernel_shape", A::Is(&[k, k])), ("pads", A::Is(&[k / 2; 4])), ("strides", A::Is(&[1, 1]))])
}

/// One block as YOLOv9 writes it: a convolution with SiLU, split in two, one half through
/// another convolution and a pool, everything concatenated, then the box head's shapes.
fn block() -> Vec<u8> {
    let nodes = [
        conv("c1", "images", "c1", 3),
        node("Sigmoid", &["c1"], &["s1"], &[]),
        node("Mul", &["c1", "s1"], &["x"], &[]),
        node("Split", &["x"], &["a", "b"], &[("axis", A::I(1)), ("num_outputs", A::I(2))]),
        conv("c2", "b", "c2", 1),
        node("Sigmoid", &["c2"], &["s2"], &[]),
        node("Mul", &["s2", "c2"], &["y"], &[]),
        node("MaxPool", &["y"], &["p"], &[("kernel_shape", A::Is(&[5, 5])), ("pads", A::Is(&[2; 4])), ("strides", A::Is(&[1, 1]))]),
        node("Add", &["y", "p"], &["sum"], &[]),
        node("Concat", &["a", "b", "y", "sum"], &["cat"], &[("axis", A::I(1))]),
        node("Reshape", &["cat", "shape"], &["flat"], &[]),
        node("Softmax", &["flat"], &["soft"], &[("axis", A::I(1))]),
        node("Mul", &["soft", "scale"], &["out"], &[]),
    ];
    let mut shape = Vec::new();
    int(&mut shape, 1, 3);
    int(&mut shape, 2, 7);
    bytes(&mut shape, 8, b"shape");
    bytes(&mut shape, 9, &[1i64, 16, -1].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>());
    let init = [
        floats("c1.w", &[8, 3, 3, 3], |i| i as f32 * 0.01),
        floats("c1.b", &[8], |i| i as f32),
        floats("c2.w", &[4, 4, 1, 1], |i| i as f32 * 0.1),
        floats("c2.b", &[4], |_| 0.5),
        floats("scale", &[], |_| 2.0),
        shape,
    ];
    model(&nodes, &init, ("images", &[1, 3, 6, 10]), "out")
}

fn planned(bytes: &[u8]) -> Plan {
    plan::plan(&onnx::parse(bytes).unwrap()).unwrap()
}

fn kernels(p: &Plan) -> Vec<Kernel> {
    p.steps.iter().map(|s| s.kernel).collect()
}

#[test]
fn fuses_views_and_places() {
    let p = planned(&block());
    // The input becomes an image; both SiLUs are fused; the split is two views; c1 (the
    // split's source), c2 and the sum are computed inside the Concat's buffer, so nothing
    // is copied into it.
    assert_eq!(
        kernels(&p),
        [Kernel::ToImage, Kernel::Conv, Kernel::Conv, Kernel::Pool, Kernel::Gather, Kernel::Binary, Kernel::ToPlain, Kernel::Softmax, Kernel::Binary],
        "the one Gather packs `y` (a run of the Concat's channels) for the Add"
    );
    let value = |name: &str| p.values.iter().rfind(|v| v.name == name).unwrap();
    assert_eq!(value("x").image, Some((16, 0)));
    assert_eq!((value("a").image, value("b").image), (Some((16, 0)), Some((16, 4))));
    assert_eq!(value("y").image, Some((16, 8)));
    assert_eq!(value("sum").image, Some((16, 12)));
    assert_eq!(value("cat").loc, value("x").loc);
    assert_eq!(value("cat").shape, [1, 16, 6, 10]);
    assert_eq!(value("flat").shape, [1, 16, 60]);
    // Input first and output after it in the shared region, both in ONNX's order.
    assert_eq!(p.values[p.input].loc, Loc::Io(0));
    assert!(matches!(p.values[p.output].loc, Loc::Io(o) if o >= 3 * 6 * 10 * 4));
    assert_eq!(p.values[p.output].shape, [1, 16, 60]);
    // First convolution: 3 input channels cannot be read four at a time and are not split.
    let Arg::Imm(cfg) = p.steps[1].args[10] else { panic!() };
    assert_eq!((cfg & 0xff, cfg >> 24 & 0xff, cfg >> 32 & 0xff, cfg >> 40 & 0xff, cfg >> 48), (3, 1, 0, 0, 1));
}

/// The largest float index each pointer argument of a launch reaches, by kernel: what
/// gpu/kernels/yolo.cu reads and writes for these parameters.
fn extents(kernel: Kernel, a: &[u64]) -> Vec<(usize, u64)> {
    match kernel {
        Kernel::Conv => {
            let (icg, ih, iw, oc, oh, ow, cfg, strides) = (a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11]);
            let (k, groups) = (cfg & 0xff, cfg >> 48);
            let quads = oc.div_ceil(4);
            vec![(0, (oh * ow - 1) * (strides >> 32) + oc), (1, (ih * iw - 1) * (strides & 0xFFFF_FFFF) + icg * groups), (2, quads * k * k * icg * 4), (3, quads * 4)]
        }
        Kernel::Unary => vec![(0, (a[2] / a[4] - 1) * a[5] + a[4]), (1, a[2])],
        Kernel::Binary => vec![(0, (a[3] / a[5] - 1) * a[6] + a[5]), (1, a[3]), (2, a[3])],
        Kernel::Gather => vec![(0, (a[2] - 1) * a[4] + a[5] + a[3]), (1, (a[2] - 1) * a[6] + a[7] + a[3])],
        Kernel::Transpose => vec![(0, a[2] * a[3] * a[4] * a[5]), (1, a[2] * a[3] * a[4] * a[5])],
        Kernel::Softmax => vec![(0, a[2] * a[3] * a[4]), (1, a[2] * a[3] * a[4])],
        Kernel::Pool => vec![(0, (a[5] * a[6] - 1) * (a[8] >> 32) + a[2]), (1, (a[3] * a[4] - 1) * (a[8] & 0xFFFF_FFFF) + a[2])],
        Kernel::Upsample => vec![(0, (a[3] * a[5] * a[4] * a[5] - 1) * (a[6] >> 32) + a[2]), (1, (a[3] * a[4] - 1) * (a[6] & 0xFFFF_FFFF) + a[2])],
        Kernel::ToImage => vec![(0, (a[3] - 1) * a[4] + a[2]), (1, a[2] * a[3])],
        Kernel::ToPlain => vec![(0, a[2] * a[3]), (1, (a[3] - 1) * a[4] + a[2])],
        Kernel::ImageU8 => vec![(0, a[2]), (1, a[2].div_ceil(4))],
    }
}

fn assert_in_bounds(p: &Plan) {
    for (i, s) in p.steps.iter().enumerate() {
        let raw: Vec<u64> = s.args.iter().map(|a| if let Arg::Imm(v) = a { *v } else { 0 }).collect();
        for (arg, floats) in extents(s.kernel, &raw) {
            let Arg::At(loc) = s.args[arg] else { panic!("step {i}: argument {arg} of {:?} is not an address", s.kernel) };
            let (at, region) = match loc {
                Loc::Const(o) => (o, p.consts.len() as u64),
                Loc::Act(o) => (o, p.act_bytes),
                Loc::Io(o) => (o, p.io_bytes),
            };
            assert!(at % 4 == 0 && at + floats * 4 <= region, "step {i} ({:?}): argument {arg} reaches {} of a {region}-byte region", s.kernel, at + floats * 4);
        }
        assert!(s.grid >= 1);
    }
}

#[test]
fn byte_frames() {
    let bytes = block();
    let p = plan::plan_for(&onnx::parse(&bytes).unwrap(), plan::Input::Bytes { scale: 0.5 }).unwrap();
    // The frame is read from the start of the shared region and scaled into an image the
    // first convolution reads directly.
    assert_eq!(kernels(&p)[..2], [Kernel::ImageU8, Kernel::Conv]);
    assert_eq!(p.steps[0].args[1], Arg::At(Loc::Io(0)));
    assert_eq!(p.steps[0].args[3], Arg::Imm(0.5f32.to_bits() as u64));
    assert_eq!(p.input_bytes, 3 * 6 * 10);
    assert_eq!(planned(&bytes).input_bytes, 3 * 6 * 10 * 4);
    assert_in_bounds(&p);
}

#[test]
fn launches_stay_inside_the_regions() {
    assert_in_bounds(&planned(&block()));
    // The model Frigate runs, when a checkout has it (out/ is not in the repository).
    if let Ok(bytes) = std::fs::read(std::env::var("PRISM_DETECT_MODEL").unwrap_or_default()) {
        let p = planned(&bytes);
        assert_in_bounds(&p);
        assert!(p.steps.len() < 512, "one launch list in gpud");
    }
}

#[test]
fn malformed_models_are_refused() {
    let good = block();
    // Every truncation and every single-byte change parses and plans to a result.
    for end in 0..good.len() {
        if let Ok(m) = onnx::parse(&good[..end]) {
            let _ = plan::plan(&m);
        }
    }
    for at in 0..good.len() {
        let mut bad = good.clone();
        for flip in [0x01u8, 0x80, 0xFF] {
            bad[at] ^= flip;
            if let Ok(m) = onnx::parse(&bad)
                && let Ok(p) = plan::plan(&m)
            {
                assert_in_bounds(&p);
            }
            bad[at] ^= flip;
        }
    }
    // Weights that do not match the input, an unknown operator, a forward reference.
    let refuse = |nodes: &[Vec<u8>], init: &[Vec<u8>]| plan::plan(&onnx::parse(&model(nodes, init, ("images", &[1, 3, 8, 8]), "out")).unwrap()).unwrap_err();
    let w = |ic| [floats("c.w", &[4, ic, 3, 3], |_| 1.0), floats("c.b", &[4], |_| 0.0)];
    assert!(refuse(&[conv("c", "images", "out", 3)], &w(5)).contains("weights do not match"));
    assert!(refuse(&[node("Gemm", &["images"], &["out"], &[])], &[]).contains("not supported"));
    assert!(refuse(&[node("Add", &["images", "later"], &["out"], &[]), conv("c", "images", "later", 3)], &w(3)).contains("must be a constant"));
    assert!(refuse(&[node("Conv", &["images", "c.w", "c.b"], &["out"], &[("kernel_shape", A::Is(&[3, 3])), ("auto_pad", A::S("SAME_UPPER"))])], &w(3)).contains("auto_pad"));
}
