//! Only authd publishes machine-owned route records; the gate ignores user lookalikes.
use alloc::{string::String, vec::Vec};
use prism_web::route::{self, Route};
pub fn command(line: &str) -> Result<String, String> {
    let s = super::machine();
    let mut rows = Vec::new();
    // Every route the gate serves: a copy stands in while its original's node is gone.
    for id in s.records("route").map_err(|e| e.msg)? {
        if !super::machine_owned(&s, id) {
            continue;
        }
        let bytes = s.read_all(id).map_err(|e| e.msg)?;
        rows.push((id, Route::parse(core::str::from_utf8(&bytes).map_err(|_| "invalid route text")?)?));
    }
    if line == "list" || line.is_empty() {
        let mut out = String::new();
        for (_, r) in &rows {
            out.push_str(&alloc::format!(
                "{} {} -> {}:{} app={} auth={} expose={}\n",
                r.host,
                r.path,
                r.workload,
                r.port,
                r.app,
                r.auth,
                if r.lan { "lan" } else { "internet" }
            ));
        }
        if out.len() > prism_abi::IPC_DATA_BYTES {
            return Err("too many routes for list; inspect tagged route records with store".into());
        }
        return Ok(if out.is_empty() { "no routes\n".into() } else { out });
    }
    if let Some(text) = line.strip_prefix("add\n") {
        let r = Route::parse(text)?;
        let mut all: Vec<_> = rows.iter().map(|(_, r)| r.clone()).collect();
        all.push(r.clone());
        route::validate(&all)?;
        let mut node = 0;
        // Not tagged `gate`: a service writes what carries its name, and routes are authd's.
        super::write_record(&mut node, &["route", "backup"], r.render().as_bytes())?;
        return Ok(alloc::format!("route {} {} added (reload within five seconds)\n", r.host, r.path));
    }
    if let Some(rest) = line.strip_prefix("remove ") {
        let mut f = rest.split_whitespace();
        let host = f.next().ok_or("host required")?;
        let path = f.next().unwrap_or("/");
        let (id, _) = rows.iter().find(|(_, r)| r.host == host && r.path == path).ok_or("no such route")?;
        if s.stat(*id).is_ok_and(|st| st.has("backup-copy")) {
            // Deleting the stand-in would not stop the original coming back with its node.
            return Err("this route lives on a node that is out of reach; remove it when that node is back".into());
        }
        // The copies too: casd keeps a copy when its original goes.
        let copies = s.copies_of(*id).map_err(|e| e.msg)?;
        s.delete(*id).map_err(|e| e.msg)?;
        for c in copies {
            let _ = s.delete(c);
        }
        return Ok("route removed\n".into());
    }
    Err("usage: route list | add <host> --to workload:<name>:<port> [--auth public|prism|...] [--path /...] [--app name] [--trust app] [--expose lan|internet] [--strip yes|no] | remove <host> [path]".into())
}
