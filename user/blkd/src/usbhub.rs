//! USB hubs: every device on the controller, the ones on its root ports and the ones behind
//! hubs (external ones, and the ones inside enclosures and front panels), found once when
//! the service starts. A hub's ports are powered, read and reset with the hub class's
//! control requests; its status-change endpoint is not used.

use alloc::vec::Vec;

use prism_rt::{dprintln, sys};

use crate::xhci::{UsbDevice, Xhci};

/// Hubs below a root port that are followed (USB allows five).
const MAX_DEPTH: u32 = 5;

const PORT_POWER: u16 = 8;
const PORT_RESET: u16 = 4;
const C_PORT_CONNECTION: u16 = 16;
const C_PORT_RESET: u16 = 20;
const C_PORT_LINK_STATE: u16 = 25;
const C_BH_PORT_RESET: u16 = 29;

fn pause(ms: u64) {
    let until = sys::uptime_ms() + ms;
    while sys::uptime_ms() < until {
        sys::yield_now();
    }
}

/// Where a device is, for messages: `3` (a root port), `3.2` (port 2 of the hub there).
pub fn place(d: &UsbDevice) -> alloc::string::String {
    let mut s = alloc::format!("{}", d.port);
    let mut route = d.route;
    while route != 0 {
        s.push_str(&alloc::format!(".{}", route & 0xF));
        route >>= 4;
    }
    s
}

/// Every device that is not a hub, addressed, with its descriptors read.
pub fn devices(x: &mut Xhci) -> Vec<UsbDevice> {
    let mut found = Vec::new();
    for (port, speed) in x.connected() {
        match x.attach(port, speed) {
            Ok(d) if d.class == 9 => walk(x, d, 0, &mut found),
            Ok(d) => found.push(d),
            Err(e) => dprintln!("usb: port {port}: {e}"),
        }
    }
    found
}

fn port_status(x: &mut Xhci, hub: &mut UsbDevice, port: u8) -> Result<(u16, u16), alloc::string::String> {
    let mut st = [0u8; 4];
    x.control(hub, 0xA3, 0, 0, port as u16, &mut st, false)?;
    Ok((u16::from_le_bytes([st[0], st[1]]), u16::from_le_bytes([st[2], st[3]])))
}

/// Enable a hub's port that has a device connected (`status` as just read): the device's
/// speed, or None when the port did not enable.
fn enable(x: &mut Xhci, hub: &mut UsbDevice, port: u8, mut status: u16) -> Result<Option<u8>, alloc::string::String> {
    let superspeed = hub.speed >= 4;
    // A USB 2 port is enabled by a reset; a SuperSpeed port enables itself, and is reset
    // only when it has not.
    if !superspeed || status & 2 == 0 {
        x.control(hub, 0x23, 3, PORT_RESET, port as u16, &mut [], true)?;
        let until = sys::uptime_ms() + 1000;
        loop {
            pause(10);
            status = port_status(x, hub, port)?.0;
            if status & 1 << 4 == 0 && status & 2 != 0 || sys::uptime_ms() > until {
                break;
            }
        }
    }
    for change in [C_PORT_CONNECTION, C_PORT_RESET].into_iter().chain(superspeed.then_some([C_PORT_LINK_STATE, C_BH_PORT_RESET]).into_iter().flatten()) {
        let _ = x.control(hub, 0x23, 1, change, port as u16, &mut [], true);
    }
    if status & 2 == 0 {
        return Ok(None);
    }
    // Recovery time after a reset, before the first request.
    pause(10);
    Ok(Some(if superspeed {
        hub.speed
    } else if status & 1 << 9 != 0 {
        2
    } else if status & 1 << 10 != 0 {
        3
    } else {
        1
    }))
}

/// A device that was at root port `port` and `route` and stopped answering, addressed anew
/// if something is connected there now. Its hubs are taken to be still there.
pub fn again(x: &mut Xhci, port: u8, route: u32) -> Result<Option<UsbDevice>, alloc::string::String> {
    if route == 0 {
        return match x.root_port_again(port) {
            Some(speed) => x.attach(port, speed).map(Some),
            None => Ok(None),
        };
    }
    // The last hub on the way: the route without its highest port.
    let depth = (31 - route.leading_zeros()) / 4;
    let (hub_route, hub_port) = (route & !(0xF << (4 * depth)), (route >> (4 * depth)) as u8);
    let Some(i) = x.hubs.iter().position(|h| h.port == port && h.route == hub_route) else { return Err("its hub is not known".into()) };
    let mut hub = x.hubs.swap_remove(i);
    let result = (|| {
        let (status, _) = port_status(x, &mut hub, hub_port)?;
        if status & 1 == 0 {
            let _ = x.control(&mut hub, 0x23, 1, C_PORT_CONNECTION, hub_port as u16, &mut [], true);
            return Ok(None);
        }
        let Some(speed) = enable(x, &mut hub, hub_port, status)? else { return Ok(None) };
        let tt = if speed < 3 && hub.speed == 3 { Some((hub.slot, hub_port)) } else if speed < 3 { hub.tt } else { None };
        x.attach_at(port, route, speed, tt).map(Some)
    })();
    x.hubs.push(hub);
    result
}

/// The devices behind `hub`, which is `depth` hubs below its root port.
fn walk(x: &mut Xhci, mut hub: UsbDevice, depth: u32, found: &mut Vec<UsbDevice>) {
    let at = place(&hub);
    let superspeed = hub.speed >= 4;
    let result = (|| -> Result<(), alloc::string::String> {
        let mut desc = [0u8; 12];
        let len = if superspeed { 12 } else { 9 };
        x.control(&mut hub, 0xA0, 6, if superspeed { 0x2A00 } else { 0x2900 }, 0, &mut desc[..len], false)?;
        let ports = desc[2].min(15);
        if ports == 0 {
            return Err("a hub with no ports".into());
        }
        hub.hub_ports = ports;
        let value = hub.config.get(5).copied().unwrap_or(1);
        x.configure(&mut hub, value, &[])?;
        if superspeed {
            // A SuperSpeed hub is told how deep it is (it routes packets by it).
            x.control(&mut hub, 0x20, 12, depth as u16, 0, &mut [], true)?;
        }
        for port in 1..=ports {
            let _ = x.control(&mut hub, 0x23, 3, PORT_POWER, port as u16, &mut [], true);
        }
        // Power good (the hub's own figure, in 2 ms), then time for what is plugged in to
        // show itself.
        pause((desc[5] as u64 * 2).max(100) + 400);
        dprintln!("usb: hub at {at} ({:04x}:{:04x}), {ports} ports", hub.vendor, hub.product);
        for port in 1..=ports {
            let (status, _) = port_status(x, &mut hub, port)?;
            if status & 1 == 0 {
                continue;
            }
            let Some(speed) = enable(x, &mut hub, port, status)? else {
                dprintln!("usb: hub at {at}: port {port} did not enable after a reset");
                continue;
            };
            // A low- or full-speed device behind a high-speed hub is spoken to through
            // that hub; behind a slower hub, through whatever that hub is spoken through.
            let tt = if speed < 3 && hub.speed == 3 { Some((hub.slot, port)) } else if speed < 3 { hub.tt } else { None };
            let route = hub.route | (port as u32) << (4 * depth);
            match x.attach_at(hub.port, route, speed, tt) {
                Ok(d) if d.class == 9 && depth + 1 < MAX_DEPTH => walk(x, d, depth + 1, found),
                Ok(d) if d.class == 9 => dprintln!("usb: a hub at {} is too deep, not followed", place(&d)),
                Ok(d) => found.push(d),
                Err(e) => dprintln!("usb: port {at}.{port}: {e}"),
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        dprintln!("usb: hub at {at}: {e}");
    }
    x.hubs.push(hub);
}
