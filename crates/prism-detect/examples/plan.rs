//! `cargo run -p prism-detect --example plan -- <model.onnx> <out dir>`: plan a model on
//! the host and write `plan.json` (launches and named values) and `consts.bin` for
//! `tools/check_detector.py`, which runs the same launches on a local GPU and compares
//! every value with ONNX Runtime.

use std::fmt::Write;

use prism_detect::plan::{Arg, Loc};

fn loc(l: Loc) -> String {
    match l {
        Loc::Const(o) => format!("[\"c\",{o}]"),
        Loc::Act(o) => format!("[\"a\",{o}]"),
        Loc::Io(o) => format!("[\"i\",{o}]"),
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let bytes_input = args.iter().any(|a| a == "--bytes");
    args.retain(|a| a != "--bytes");
    // --positions=4 --min-products=128: how convolutions are threaded (plan::Options).
    let mut options = prism_detect::plan::Options::default();
    for a in &args {
        if let Some(v) = a.strip_prefix("--positions=") {
            options.positions = v.parse().expect("--positions");
        }
        if let Some(v) = a.strip_prefix("--min-products=") {
            options.min_products = v.parse().expect("--min-products");
        }
    }
    args.retain(|a| !a.starts_with("--"));
    if args.len() != 3 {
        eprintln!("usage: plan <model.onnx> <out dir> [--bytes]   (--bytes: the input is a [H, W, C] byte frame scaled by 1/255)");
        std::process::exit(2);
    }
    let bytes = std::fs::read(&args[1]).expect("read model");
    let model = prism_detect::onnx::parse(&bytes).unwrap_or_else(|e| panic!("parse: {e}"));
    let how = if bytes_input { prism_detect::plan::Input::Bytes { scale: 1.0 / 255.0 } } else { prism_detect::plan::Input::Floats };
    options.input = how;
    let plan = prism_detect::plan::plan_with(&model, options).unwrap_or_else(|e| panic!("plan: {e}"));
    let mut j = String::new();
    write!(j, "{{\"block\":{},\"act_bytes\":{},\"io_bytes\":{},\"bytes_input\":{bytes_input},\"const_bytes\":{},\"input\":{},\"output\":{},\n\"steps\":[\n", prism_detect::plan::BLOCK, plan.act_bytes, plan.io_bytes, plan.consts.len(), plan.input, plan.output).unwrap();
    for (i, s) in plan.steps.iter().enumerate() {
        let a: Vec<String> = s
            .args
            .iter()
            .map(|a| match a {
                Arg::At(l) => loc(*l),
                Arg::Imm(v) => v.to_string(),
            })
            .collect();
        writeln!(j, "{}{{\"kernel\":\"{}\",\"grid\":{},\"node\":{},\"args\":[{}]}}", if i == 0 { "" } else { "," }, s.kernel.name(), s.grid, s.node, a.join(",")).unwrap();
    }
    j.push_str("],\n\"values\":[\n");
    for (i, v) in plan.values.iter().enumerate() {
        // ONNX names are free text: escape what JSON requires.
        let name: String = v.name.chars().flat_map(|c| if c == '"' || c == '\\' { vec!['\\', c] } else if c.is_control() { vec!['?'] } else { vec![c] }).collect();
        writeln!(j, "{}{{\"name\":\"{}\",\"loc\":{},\"shape\":{:?},\"image\":{}}}", if i == 0 { "" } else { "," }, name, loc(v.loc), v.shape, v.image.map_or(String::from("null"), |(s, o)| format!("[{s},{o}]"))).unwrap();
    }
    j.push_str("]}\n");
    std::fs::create_dir_all(&args[2]).expect("create out dir");
    std::fs::write(format!("{}/plan.json", args[2]), j).expect("write plan");
    std::fs::write(format!("{}/consts.bin", args[2]), &plan.consts).expect("write consts");
    let mut counts = std::collections::BTreeMap::new();
    for s in &plan.steps {
        *counts.entry(s.kernel.name()).or_insert(0) += 1;
    }
    let waits = plan.independent_of_next().iter().filter(|&&free| !free).count();
    println!("{} nodes -> {} launches {:?}, {waits} of them wait for the one before; constants {} KiB, activations {} KiB", model.nodes.len(), plan.steps.len(), counts, plan.consts.len() >> 10, plan.act_bytes >> 10);
}
