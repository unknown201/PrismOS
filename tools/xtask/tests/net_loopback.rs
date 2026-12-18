#[path = "../../../user/netd/src/loopback.rs"]
mod loopback;
use loopback::{Route, contains_localhost, outbound};

#[test]
fn localhost_ip_frames_reflect_only_to_the_originating_mac() {
    let mut frame = vec![0u8; 54];
    frame[6..12].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[26..30].copy_from_slice(&[127, 0, 0, 1]);
    frame[30..34].copy_from_slice(&[127, 0, 0, 1]);
    assert!(contains_localhost(&frame));
    assert_eq!(outbound(&mut frame), Route::Reflect);
    assert_eq!(&frame[..6], &frame[6..12]);
    frame[30] = 10;
    assert_eq!(outbound(&mut frame), Route::Drop);
    frame[26] = 10;
    // 10.0.0.1 to itself is turned round (`to_itself`); to another address it goes out.
    assert_eq!(outbound(&mut frame), Route::Reflect);
    frame[33] = 2;
    assert_eq!(outbound(&mut frame), Route::Wire);
    frame[30] = 127;
    assert_eq!(outbound(&mut frame), Route::Drop);
}

#[test]
fn localhost_arp_is_answered_locally_without_a_broadcast() {
    let mut frame = vec![0u8; 42];
    frame[..6].fill(255);
    frame[6..12].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    frame[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    frame[22..28].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    frame[28..32].copy_from_slice(&[127, 0, 0, 1]);
    frame[38..42].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(outbound(&mut frame), Route::Reflect);
    assert_eq!(&frame[..6], &frame[6..12]);
    assert_eq!(&frame[20..22], &[0, 2]);
    assert_eq!(&frame[22..28], &frame[32..38]);
    assert!(contains_localhost(&frame)); // physical/tunnel ingress must reject it
    assert_eq!(outbound(&mut frame), Route::Drop); // never reflect replies repeatedly
}

#[test]
fn short_or_non_ip_frames_are_not_indexed_past_their_bounds() {
    for len in 0..42 {
        let mut frame = vec![0u8; len];
        if len >= 14 { frame[12..14].copy_from_slice(&[8, 6]); }
        assert_eq!(outbound(&mut frame), Route::Wire);
    }
}
