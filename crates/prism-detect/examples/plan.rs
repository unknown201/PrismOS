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
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: plan <model.onnx> <out dir>");
        std::process::exit(2);
    }
    let bytes = std::fs::read(&args[1]).expect("read model");
    let model = prism_detect::onnx::parse(&bytes).unwrap_or_else(|e| panic!("parse: {e}"));
    let plan = prism_detect::plan::plan(&model).unwrap_or_else(|e| panic!("plan: {e}"));
    let mut j = String::new();
    write!(j, "{{\"block\":{},\"act_bytes\":{},\"io_bytes\":{},\"const_bytes\":{},\"input\":{},\"output\":{},\n\"steps\":[\n", prism_detect::plan::BLOCK, plan.act_bytes, plan.io_bytes, plan.consts.len(), plan.input, plan.output).unwrap();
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
    println!("{} nodes -> {} launches {:?}; constants {} KiB, activations {} KiB", model.nodes.len(), plan.steps.len(), counts, plan.consts.len() >> 10, plan.act_bytes >> 10);
}
