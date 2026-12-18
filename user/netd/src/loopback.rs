//! Keep localhost packets on their originating virtual interface. Ethernet is
//! only an internal framing detail here: localhost never reaches the NIC/tunnel. The same
//! for what an interface sends to its own address (`to_itself`).
#[derive(Debug, PartialEq, Eq)]
pub enum Route { Wire, Reflect, Drop }

pub fn contains_localhost(frame: &[u8]) -> bool {
    match frame.get(12..14) {
        Some([8, 0]) if frame.len() >= 34 => frame[26] == 127 || frame[30] == 127,
        Some([8, 6]) if frame.len() >= 42 => frame[28] == 127 || frame[38] == 127,
        _ => false,
    }
}

/// What an interface sends to its own address (a program connecting to a listener of
/// its own workload by the workload's address, as it may on Linux): an IPv4 packet whose
/// source is its destination, or the address question that precedes it (an ARP request
/// for the sender's own address). Unicast only.
fn to_itself(frame: &[u8]) -> bool {
    match frame.get(12..14) {
        Some([8, 0]) if frame.len() >= 34 => frame[26..30] == frame[30..34] && !matches!(frame[26], 0 | 224..=255),
        Some([8, 6]) if frame.len() >= 42 => frame[14..22] == [0, 1, 8, 0, 6, 4, 0, 1] && frame[28..32] == frame[38..42] && !matches!(frame[28], 0 | 224..=255),
        _ => false,
    }
}

pub fn outbound(frame: &mut [u8]) -> Route {
    if !contains_localhost(frame) && !to_itself(frame) { return Route::Wire; }
    let source: [u8; 6] = frame[6..12].try_into().unwrap();
    let own = to_itself(frame);
    match frame.get(12..14) {
        Some([8, 0]) if own || frame[26] == 127 && frame[30] == 127 => {
            frame[..6].copy_from_slice(&source);
            Route::Reflect
        }
        Some([8, 6]) if own || frame[14..22] == [0, 1, 8, 0, 6, 4, 0, 1] && frame[28] == 127 && frame[38] == 127 => {
            let sender: [u8; 4] = frame[28..32].try_into().unwrap();
            let target: [u8; 4] = frame[38..42].try_into().unwrap();
            frame[..6].copy_from_slice(&source);
            frame[20..22].copy_from_slice(&2u16.to_be_bytes());
            frame[22..28].copy_from_slice(&source);
            frame[28..32].copy_from_slice(&target);
            frame[32..38].copy_from_slice(&source);
            frame[38..42].copy_from_slice(&sender);
            Route::Reflect
        }
        _ => Route::Drop,
    }
}
