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
//! `tpm: OK` or panics.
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
    println!("tpm: OK");
}
