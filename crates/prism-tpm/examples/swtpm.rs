//! prism-tpm against a real TPM implementation: a software TPM (`swtpm socket --tpm2
//! --server type=tcp,port=<port>,disconnect --flags not-need-init`) reached over TCP, where every
//! command is written whole and its answer read whole.
//!
//!   cargo run -p prism-tpm --example swtpm -- 127.0.0.1:2321
//!
//! QEMU for Windows ships no software TPM; the one used is Alpine's `swtpm` package
//! (community repository) inside the throwaway Linux VM of tools/zfs_vm.py, with the VM's
//! port forwarded (`hostfwd=tcp:127.0.0.1:2321-:2321` on its `-nic user`).
//!
//! Seals a secret to PCRs 0, 4 and 7, unseals it, checks that a changed PCR refuses it,
//! that the sealed parts survive as text, and that damaged parts are refused. Prints
//! Then the measured kind (security review 4, M5 C): a slot tied to the TPM's counter
//! opens only while the counter reads what it names, and a slot sealed ahead to a PCR 9
//! that does not exist yet opens once PCR 9 gets there. Prints `tpm: OK` or panics.
use std::io::{Read, Write};
use std::net::TcpStream;

use prism_tpm::{Error, Sealed, Transport};

/// The address; each command has its own connection (`disconnect` on the server's side).
struct Socket(String);

impl Transport for Socket {
    fn transact(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        let mut s = TcpStream::connect(&self.0).map_err(|e| e.to_string())?;
        s.write_all(command).map_err(|e| e.to_string())?;
        let mut head = [0u8; 10];
        s.read_exact(&mut head).map_err(|e| e.to_string())?;
        let size = u32::from_be_bytes(head[2..6].try_into().unwrap()) as usize;
        let mut answer = head.to_vec();
        answer.resize(size.max(10), 0);
        s.read_exact(&mut answer[10..]).map_err(|e| e.to_string())?;
        Ok(answer)
    }
}

/// The measured kind of slot: PCRs 0, 4, 7 and 9, and the counter.
fn measured(t: &mut Socket, secret: &[u8]) {
    let refused = |r: prism_tpm::Result<Vec<u8>>, when: &str| match r {
        Err(Error::Tpm(code)) => code,
        other => panic!("{when}: not refused: {other:?}"),
    };
    let pcrs = 1 << 0 | 1 << 4 | 1 << 7 | 1 << prism_tpm::PCR_BOOT;
    let now = prism_tpm::pcr_read(t, pcrs).expect("read PCRs 0, 4, 7, 9");
    assert_eq!(now.len(), 4);
    println!("tpm: PCRs read; PCR 9 is {:02x}{:02x}..", now[3][0], now[3][1]);
    // The counter: made at its first use, and from then on only counting up.
    let n = match prism_tpm::counter_read(t).expect("read the counter") {
        Some(n) => n,
        None => prism_tpm::counter_increment(t).expect("make the counter"),
    };
    assert_eq!(prism_tpm::counter_read(t).expect("read the counter again"), Some(n));
    println!("tpm: the counter reads {n}");
    // A slot for the counter's next value: dead until the counter is there.
    let slot = prism_tpm::seal_to(t, secret, pcrs, None, Some(n + 1)).expect("seal for the counter's next value");
    assert_eq!(Sealed::from_text(&slot.to_text()).as_ref(), Some(&slot));
    let code = refused(prism_tpm::unseal(t, &slot), "a slot for a counter value not reached");
    assert_eq!(code, prism_tpm::RC_POLICY, "the counter's refusal is the policy command's own");
    assert_eq!(prism_tpm::counter_increment(t).expect("count"), n + 1);
    assert_eq!(prism_tpm::unseal(t, &slot).expect("unseal with the counter there"), secret);
    println!("tpm: a slot tied to counter {} is refused before ({code:#x}) and opens once the counter is there", n + 1);
    // Sealed ahead: to the PCR 9 one more measurement will give, the others as they are.
    let more = [0x33u8; 32];
    let next = prism_tpm::sha256(&[&now[3], &more]);
    let ahead = prism_tpm::seal_to(t, secret, pcrs, Some(&prism_tpm::pcr_digest(&[now[0], now[1], now[2], next])), Some(n + 1)).expect("seal ahead");
    let code = refused(prism_tpm::unseal(t, &ahead), "a slot sealed ahead, before its measurement exists");
    prism_tpm::extend(t, prism_tpm::PCR_BOOT, &more).expect("extend PCR 9");
    assert_eq!(prism_tpm::pcr_read(t, 1 << prism_tpm::PCR_BOOT).expect("read PCR 9"), vec![next], "PCR 9 is not what was worked out for it");
    assert_eq!(prism_tpm::unseal(t, &ahead).expect("unseal the slot sealed ahead"), secret);
    let old = refused(prism_tpm::unseal(t, &slot), "the slot of the measurement before");
    println!("tpm: a slot sealed ahead is refused before ({code:#x}), opens once PCR 9 is what was worked out, and the earlier slot is refused then ({old:#x})");
    // The counter moves on: every slot that names an earlier value is dead for good.
    assert_eq!(prism_tpm::counter_increment(t).expect("count on"), n + 2);
    let code = refused(prism_tpm::unseal(t, &ahead), "a slot older than the counter");
    assert_eq!(code, prism_tpm::RC_POLICY);
    println!("tpm: after the counter moved on, the slot is refused ({code:#x})");
}

fn main() {
    let address = std::env::args().nth(1).expect("the software TPM's address");
    let mut t = Socket(address);
    prism_tpm::startup(&mut t).expect("startup");
    let random = prism_tpm::random(&mut t, 32).expect("random");
    assert_eq!(random.len(), 32);
    println!("tpm: started; 32 random bytes");

    let pcrs = 1 << 0 | 1 << 4 | 1 << 7;
    let secret: Vec<u8> = (0..32).map(|i| i * 7 + 1).collect();
    let sealed = prism_tpm::seal(&mut t, &secret, pcrs).expect("seal");
    println!("tpm: sealed: public {} bytes, private {} bytes", sealed.public.len(), sealed.private.len());
    assert!(!sealed.private.windows(8).any(|w| w == &secret[..8]), "the secret is readable in what is kept");

    assert_eq!(prism_tpm::unseal(&mut t, &sealed).expect("unseal"), secret);
    assert_eq!(prism_tpm::unseal(&mut t, &sealed).expect("unseal twice"), secret);
    println!("tpm: unsealed, twice");

    let text = sealed.to_text();
    let back = Sealed::from_text(&text).expect("the text reads back");
    assert_eq!(prism_tpm::unseal(&mut t, &back).expect("unseal from text"), secret);
    println!("tpm: unsealed from its text form ({} characters)", text.len());

    // Damaged parts are refused by the TPM (its integrity check), not handed back wrong.
    let mut damaged = sealed.clone();
    let last = damaged.private.len() - 1;
    damaged.private[last] ^= 1;
    assert!(matches!(prism_tpm::unseal(&mut t, &damaged), Err(Error::Tpm(_))), "a damaged private part was accepted");
    println!("tpm: a damaged sealed part is refused");

    // A PCR outside the policy may change.
    prism_tpm::extend(&mut t, 9, &[0x11; 32]).expect("extend PCR 9");
    assert_eq!(prism_tpm::unseal(&mut t, &sealed).expect("unseal after PCR 9 changed"), secret);
    // One inside it may not: a different boot chain does not get the secret.
    prism_tpm::extend(&mut t, 4, &[0x22; 32]).expect("extend PCR 4");
    match prism_tpm::unseal(&mut t, &sealed) {
        Err(Error::Tpm(code)) => println!("tpm: after PCR 4 changed the secret is refused (response code {code:#x})"),
        other => panic!("after PCR 4 changed: {other:?}"),
    }
    // Sealing again under the new values works (what an update does while unlocked).
    let again = prism_tpm::seal(&mut t, &secret, pcrs).expect("seal again");
    assert_eq!(prism_tpm::unseal(&mut t, &again).expect("unseal the new one"), secret);
    println!("tpm: sealed again under the new measurements, unsealed");
    // Nothing is left loaded in the TPM: a dozen more rounds do not run out of slots.
    for _ in 0..12 {
        assert_eq!(prism_tpm::unseal(&mut t, &again).expect("unseal repeatedly"), secret);
    }
    // What init does after its one unseal of a start (security review 4, M5): closed
    // until a reset, for every seal over those PCRs.
    prism_tpm::close(&mut t, again.pcrs).expect("close");
    match prism_tpm::unseal(&mut t, &again) {
        Err(Error::Tpm(code)) => println!("tpm: closed: the secret is refused until a reset (response code {code:#x})"),
        other => panic!("after close the secret was not refused: {other:?}"),
    }
    measured(&mut t, &secret);
    println!("tpm: OK");
}
