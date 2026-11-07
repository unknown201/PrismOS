//! Keep localhost packets on their originating virtual interface. Ethernet is
//! only an internal framing detail here: localhost never reaches the NIC/tunnel.
#[derive(Debug, PartialEq, Eq)]
pub enum Route { Wire, Reflect, Drop }

pub fn contains_localhost(frame: &[u8]) -> bool {
    match frame.get(12..14) {
        Some([8, 0]) if frame.len() >= 34 => frame[26] == 127 || frame[30] == 127,
        Some([8, 6]) if frame.len() >= 42 => frame[28] == 127 || frame[38] == 127,
        _ => false,
    }
}

pub fn outbound(frame: &mut [u8]) -> Route {
    if !contains_localhost(frame) { return Route::Wire; }
    let source: [u8; 6] = frame[6..12].try_into().unwrap();
    match frame.get(12..14) {
        Some([8, 0]) if frame[26] == 127 && frame[30] == 127 => {
            frame[..6].copy_from_slice(&source);
            Route::Reflect
        }
        Some([8, 6]) if frame[14..22] == [0, 1, 8, 0, 6, 4, 0, 1] && frame[28] == 127 && frame[38] == 127 => {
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
