//! The machine's networks (VLAN proposal V3). `lan` (the untagged network the nodes are on)
//! and `internal` (G2) always exist; an admin defines the others, each a VLAN:
//!
//! ```text
//! net define cameras vlan 125
//! net networks
//! net undefine cameras
//! ```
//!
//! A definition is a store node at `/etc/networks/<name>` tagged `network network:<name>
//! backup`, with the attribute `vlan`, written by the machine (procd) after authd confirmed
//! the caller is an admin, so it is the same on every node and survives the one holding it.
//! A workload uses a network only if its manifest lists it and its principal may `use
//! network:<name>` (authd: `lan` and `internal` open by default, defined networks closed).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use prism_netcfg::defs;
use prism_store::Cluster;

fn store() -> Cluster {
    Cluster::new(crate::STORE, crate::FABRIC)
}

/// Every defined network, `(name, vlan, store ids)`, by name. Only nodes the machine wrote
/// count: a person cannot define a network by writing a node with these tags.
fn definitions(s: &Cluster) -> Vec<(String, u16, Vec<u64>)> {
    let mut out: Vec<(String, u16, Vec<u64>)> = Vec::new();
    for id in s.find("network").unwrap_or_default() {
        let Ok(st) = s.stat(id) else { continue };
        if st.owner >= prism_abi::auth::P_FIRST {
            continue;
        }
        let Some(name) = st.tag_value("network") else { continue };
        let vlan = s
            .get_attr(id, defs::VLAN_ATTR)
            .ok()
            .flatten()
            .and_then(|v| defs::parse_vlan(core::str::from_utf8(&v).unwrap_or("")).ok());
        let Some(vlan) = vlan else { continue };
        match out.iter_mut().find(|(n, _, _)| n == name) {
            Some((_, _, ids)) => ids.push(id),
            None => out.push((name.to_string(), vlan, alloc::vec![id])),
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The VLAN a network a manifest names is on: 0 for `lan`, the definition's for the others.
pub fn vlan_of(name: &str) -> Result<u16, String> {
    if name == defs::LAN {
        return Ok(0);
    }
    definitions(&store())
        .into_iter()
        .find(|(n, _, _)| n == name)
        .map(|(_, v, _)| v)
        .ok_or_else(|| alloc::format!("network {name} is not defined (an admin defines it: `net define {name} vlan <id>`)"))
}

fn define(name: &str, vlan: u16) -> Result<String, String> {
    let s = store();
    let all = definitions(&s);
    if let Some((other, _, _)) = all.iter().find(|(n, v, _)| *v == vlan && n != name) {
        return Err(alloc::format!("VLAN {vlan} is already network {other}"));
    }
    let before = all.iter().find(|(n, _, _)| n == name).map(|(_, v, _)| *v);
    let tag = alloc::format!("network:{name}");
    let text = alloc::format!("vlan={vlan}\n");
    let id = s
        .write_path(&alloc::format!("{}/{name}", defs::DIR), &["network", &tag, "backup"], text.as_bytes())
        .map_err(|e| e.msg)?;
    s.set_attr(id, defs::VLAN_ATTR, vlan.to_string().as_bytes()).map_err(|e| e.msg)?;
    Ok(match before {
        Some(v) if v == vlan => alloc::format!("{name}: already VLAN {vlan}"),
        Some(v) => alloc::format!("{name}: VLAN {v} -> {vlan} (workloads already running keep VLAN {v} until they restart)"),
        None => alloc::format!(
            "{name}: VLAN {vlan} defined; closed by default (`policy allow use network:{name} to svc:<workload>`)"
        ),
    })
}

fn undefine(name: &str) -> Result<String, String> {
    let s = store();
    let (_, _, ids) = definitions(&s)
        .into_iter()
        .find(|(n, _, _)| n == name)
        .ok_or_else(|| alloc::format!("network {name} is not defined"))?;
    for id in ids {
        s.delete(id).map_err(|e| e.msg)?;
    }
    Ok(alloc::format!("{name}: undefined (workloads that list it no longer start; running ones keep it until they end)"))
}

fn listing() -> String {
    let mut out = String::from("lan       untagged   open by default\ninternal  -          the cluster's internal network\n");
    for (name, vlan, _) in definitions(&store()) {
        out.push_str(&alloc::format!("{name:<9} vlan {vlan:<5} closed by default: `policy allow use network:{name} to ...`\n"));
    }
    out
}

/// `net define|undefine|networks` (procd::NETWORKS): admins only.
pub fn request(caller: u64, line: &str) -> Result<String, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    // Listing is an admin's; defining and undefining networks is the console's.
    let verb = if matches!(words.as_slice(), [] | ["networks"]) { "admin" } else { "configure" };
    prism_rt::auth::require(crate::AUTHD, caller, verb, &alloc::format!("net {line}")).map_err(|e| alloc::format!("not allowed: {e}"))?;
    match words.as_slice() {
        ["define", rest @ ..] => {
            let (name, vlan) = defs::parse_define(rest)?;
            define(name, vlan)
        }
        ["undefine", name] => {
            defs::definable(name)?;
            undefine(name)
        }
        ["networks"] | [] => Ok(listing()),
        _ => Err(String::from("usage: net define <name> vlan <1-4094> | net undefine <name> | net networks")),
    }
}

/// A Linux program's networks for linuxd (`linux::NETWORKS`, before its EXEC): names from
/// `networks=` (the listen one starred), addresses from the `vif=`/`vif+=` specs (static
/// ones; DHCP and internal ones linuxd asks of netd), one endpoint each.
pub fn send_to_linuxd(linuxd: prism_abi::CapSlot, process: prism_abi::CapSlot, services: &[String], eps: &[prism_abi::CapSlot]) -> Result<(), String> {
    use prism_netcfg::route;
    let names: Vec<&str> = services.iter().find_map(|s| s.strip_prefix("networks=")).map(|l| l.split('+').collect()).unwrap_or_default();
    let specs: Vec<&str> = services.iter().filter_map(|s| s.strip_prefix("vif=").or_else(|| s.strip_prefix("vif+="))).collect();
    // 0: to a linuxd instance, whose one program's root process does not exist yet.
    let kpid = if process == 0 { 0 } else { prism_rt::thread::process_kernel_pid(process).map_err(|e| alloc::format!("process pid: {e:?}"))? };
    let mut words: Vec<u64> = Vec::new();
    let mut text = String::new();
    for (i, spec) in specs.iter().enumerate().take(eps.len()) {
        let name = names.get(i).copied().unwrap_or("");
        let (name, listen) = match name.strip_suffix('*') {
            Some(n) => (n, route::LISTEN),
            None => (name, 0),
        };
        let mode = spec.splitn(3, ';').nth(2).unwrap_or("");
        let (ip, prefix, gw, flags) = if is_internal(spec) {
            (0, 0, 0, route::INTERNAL)
        } else {
            let (addr, _) = split_vlan(mode)?;
            match prism_netcfg::manifest::parse_address(addr) {
                Ok(prism_netcfg::manifest::Address::Static { ip, prefix, gw }) => (ip, prefix, gw, 0),
                // Its gateway may come with the lease: it can be the default route already.
                _ => (0, 0, 0, route::DHCP),
            }
        };
        words.extend([ip as u64, prefix as u64, gw as u64, (flags | listen) as u64]);
        text.push_str(name);
        text.push('\0');
    }
    let n = words.len() / 4;
    if n > prism_abi::IPC_CAP_SLOTS {
        return Err(String::from("a Linux program has at most six networks"));
    }
    let mut m = prism_rt::ipc::Message::new(prism_abi::linux::NETWORKS).word(kpid).word(n as u64);
    for w in words {
        m = m.word(w);
    }
    m = m.bytes(text.as_bytes());
    for &c in &eps[..n] {
        m = m.cap(c);
    }
    let r = m.call(linuxd).map_err(|e| alloc::format!("linuxd: {e:?}"))?;
    if r.label() != 0 {
        return Err(String::from("linuxd refused the networks"));
    }
    Ok(())
}

/// Whether a VIF spec (`name;mac;mode`) is for the internal network.
pub fn is_internal(spec: &str) -> bool {
    spec.splitn(3, ';').nth(2).is_some_and(|m| m.trim().starts_with("internal"))
}

/// A VIF mode with its VLAN (`dhcp vlan 125`): the address part and the VLAN (0: none).
pub fn split_vlan(mode: &str) -> Result<(&str, u16), String> {
    match mode.trim().rsplit_once(" vlan ") {
        Some((head, id)) => Ok((head.trim(), defs::parse_vlan(id).map_err(String::from)?)),
        None => Ok((mode.trim(), 0)),
    }
}
