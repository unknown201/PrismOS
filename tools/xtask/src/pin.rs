//! Pinning a manifest's root file system to the archive an image is built with.

/// `text` (a manifest) with `rootfs_digest = "<digest>"` for every component whose
/// `rootfs` is `rootfs`, right after that line (a `rootfs_digest` such a component already
/// had is dropped; other components keep theirs): procd then runs it only on that archive.
/// Every other line is kept as it is.
pub fn pin_rootfs(text: &str, rootfs: &str, digest: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let key = |l: &str| l.split('=').next().unwrap_or("").trim().to_string();
    let value = |l: &str| l.split_once('=').map(|(_, v)| v.trim().trim_matches('"').to_string()).unwrap_or_default();
    // Each line's table: the index of the `[...]` line above it.
    let mut table = Vec::with_capacity(lines.len());
    let mut at = 0;
    for (i, l) in lines.iter().enumerate() {
        if l.trim_start().starts_with('[') {
            at = i;
        }
        table.push(at);
    }
    let pinned_tables: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| key(l) == "rootfs" && value(l) == rootfs).map(|(i, _)| table[i]).collect();
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        if key(l) == "rootfs_digest" && pinned_tables.contains(&table[i]) {
            continue;
        }
        out.push_str(l);
        out.push('\n');
        if key(l) == "rootfs" && value(l) == rootfs {
            out.push_str(&format!("rootfs_digest = \"{digest}\"\n"));
        }
    }
    out
}
