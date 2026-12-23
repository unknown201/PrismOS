//! A TPM 2.0, as far as a machine needs it to unlock its own store (single-guest roadmap,
//! Section 6.2): a secret is sealed to the machine's TPM under a policy over boot
//! measurements (PCRs), and unsealed only by that TPM while those measurements are what
//! they were. What is kept on disk (`Sealed`) is useless anywhere else.
//!
//! The commands are written out byte by byte (TPM 2.0 Library, Part 3); how they reach the
//! TPM is the caller's (`Transport`: the CRB registers on a machine, a socket to a
//! software TPM in tests). Sessions are plain: nothing is encrypted between here and the
//! TPM, which for a firmware TPM is inside the same chip set; a discrete TPM on a bus
//! someone can probe would want parameter encryption, which this does not do.
//!
//! The storage key the secret is sealed under is the owner hierarchy's primary key from the
//! standard ECC template: the TPM derives the same key again at every start, so nothing
//! of it is stored.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Commands and answers, whole: `command` goes to the TPM and its answer comes back.
pub trait Transport {
    fn transact(&mut self, command: &[u8]) -> core::result::Result<Vec<u8>, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The transport failed.
    Io(String),
    /// The TPM answered with this response code (Part 2, 6.6).
    Tpm(u32),
    /// The answer is not what the command's answer looks like.
    Malformed,
}

pub type Result<T> = core::result::Result<T, Error>;

/// The policy check failed: the measurements are not what the secret was sealed to.
pub const RC_POLICY_FAIL: u32 = 0x99D;
/// The PCR values changed (same meaning, raised by PolicyPCR itself in a real session).
pub const RC_VALUE_PCR: u32 = 0x1C4;
/// A policy command's own check failed: the counter does not read what the slot names.
pub const RC_POLICY: u32 = 0x126;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_NV_DEFINE_SPACE: u32 = 0x12A;
const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_NV_INCREMENT: u32 = 0x134;
const CC_POLICY_NV: u32 = 0x149;
const CC_NV_READ: u32 = 0x14E;
const CC_PCR_READ: u32 = 0x17E;
const CC_STARTUP: u32 = 0x144;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15E;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_START_AUTH_SESSION: u32 = 0x176;
const CC_GET_RANDOM: u32 = 0x17B;
const CC_POLICY_PCR: u32 = 0x17F;
const CC_PCR_EXTEND: u32 = 0x182;
const CC_POLICY_GET_DIGEST: u32 = 0x189;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PW: u32 = 0x4000_0009;
const ALG_AES: u16 = 0x0006;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
const ALG_ECC: u16 = 0x0023;
const ALG_CFB: u16 = 0x0043;
const ECC_NIST_P256: u16 = 0x0003;
const SE_POLICY: u8 = 0x01;
const SE_TRIAL: u8 = 0x03;
/// The TPM was started already (by the firmware): Startup's answer then.
const RC_INITIALIZE: u32 = 0x100;

/// A secret sealed to one TPM: the object's two parts as the TPM returned them, and the
/// PCRs its policy names. Kept on disk; of no use without that TPM in that state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Bit n: PCR n of the SHA-256 bank is part of the policy.
    pub pcrs: u32,
    pub public: Vec<u8>,
    pub private: Vec<u8>,
    /// The policy also says that the TPM's counter ([`COUNTER`]) reads this: a slot
    /// older than the newest one the TPM was given is refused (a boot partition put
    /// back from a copy). None: a slot from before there was a counter, or of a TPM
    /// that let none be made.
    pub counter: Option<u64>,
}

/// The PCR a measured start extends with what it starts (`boot/prism-boot`).
pub const PCR_BOOT: u32 = 9;
/// What the first stage measures in place of the loader's settings file when there is none.
pub const NO_SETTINGS: &[u8] = b"PrismOS: no boot.json";
/// The counter every slot is tied to: an NV index of the owner's range.
pub const COUNTER: u32 = 0x0180_5052;
/// NV_Read of an index nothing was written to yet (a counter never incremented).
pub const RC_NV_UNINITIALIZED: u32 = 0x14A;

/// A SHA-256 over what is given piece by piece (a file read sector by sector).
pub struct Hash(sha2::Sha256);

impl Hash {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Hash {
        Hash(sha2::Digest::new())
    }
    pub fn update(&mut self, bytes: &[u8]) {
        sha2::Digest::update(&mut self.0, bytes);
    }
    pub fn finish(self) -> [u8; 32] {
        sha2::Digest::finalize(self.0).into()
    }
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// PCR 9 after a measured start: from zero, extended with the SHA-256 of each thing the
/// first stage measured, in its order (loader, kernel, ramdisk, settings). What init
/// computes from the files on the boot partition, and compares with what the TPM reports.
pub fn measured(digests: &[[u8; 32]]) -> [u8; 32] {
    digests.iter().fold([0u8; 32], |pcr, d| sha256(&[&pcr, d]))
}

/// The digest a PCR policy names: SHA-256 over the selected PCRs' values, lowest first.
pub fn pcr_digest(values: &[[u8; 32]]) -> [u8; 32] {
    let parts: Vec<&[u8]> = values.iter().map(|v| &v[..]).collect();
    sha256(&parts)
}

struct Command(Vec<u8>);

impl Command {
    fn new(tag: u16, code: u32) -> Command {
        let mut c = Command(Vec::with_capacity(128));
        c.u16(tag);
        c.u32(0);
        c.u32(code);
        c
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    /// A sized buffer (TPM2B): a 16-bit length and the bytes.
    fn sized(&mut self, bytes: &[u8]) {
        self.u16(bytes.len() as u16);
        self.0.extend_from_slice(bytes);
    }
    /// The authorization area of a command whose one handle is authorized by an empty
    /// password.
    fn password(&mut self) {
        self.session(RS_PW);
    }
    /// The authorization area naming `session`: no nonce, no attributes, no HMAC (a policy
    /// session whose keys are empty needs none).
    fn session(&mut self, session: u32) {
        self.u32(9);
        self.u32(session);
        self.u16(0);
        self.u8(0);
        self.u16(0);
    }
    /// The list of one PCR selection: the SHA-256 bank, `pcrs` as a bit per PCR 0..23.
    fn selection(&mut self, pcrs: u32) {
        self.u32(1);
        self.u16(ALG_SHA256);
        self.u8(3);
        self.0.extend_from_slice(&pcrs.to_le_bytes()[..3]);
    }
    fn run(mut self, t: &mut dyn Transport) -> Result<Answer> {
        let len = self.0.len() as u32;
        self.0[2..6].copy_from_slice(&len.to_be_bytes());
        let bytes = t.transact(&self.0).map_err(Error::Io)?;
        let mut a = Answer { bytes, at: 0 };
        let (tag, size, code) = (a.u16()?, a.u32()?, a.u32()?);
        if size as usize != a.bytes.len() {
            return Err(Error::Malformed);
        }
        if code != 0 {
            return Err(Error::Tpm(code));
        }
        let _ = tag;
        Ok(a)
    }
}

struct Answer {
    bytes: Vec<u8>,
    at: usize,
}

impl Answer {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let s = self.bytes.get(self.at..self.at + n).ok_or(Error::Malformed)?;
        self.at += n;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn sized(&mut self) -> Result<Vec<u8>> {
        let n = self.u16()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

/// Start the TPM as after a power-on. A machine's firmware has done it; a software TPM
/// in a test has nobody else to.
pub fn startup(t: &mut dyn Transport) -> Result<()> {
    let mut c = Command::new(ST_NO_SESSIONS, CC_STARTUP);
    c.u16(0);
    match c.run(t) {
        Ok(_) | Err(Error::Tpm(RC_INITIALIZE)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `n` bytes from the TPM's random number generator (at most 32 a call).
pub fn random(t: &mut dyn Transport, n: usize) -> Result<Vec<u8>> {
    let mut c = Command::new(ST_NO_SESSIONS, CC_GET_RANDOM);
    c.u16(n.min(32) as u16);
    c.run(t)?.sized()
}

pub fn flush(t: &mut dyn Transport, handle: u32) {
    let mut c = Command::new(ST_NO_SESSIONS, CC_FLUSH_CONTEXT);
    c.u32(handle);
    let _ = c.run(t);
}

/// The storage key: the owner hierarchy's primary key from the standard ECC P-256
/// template (a restricted decryption key with AES-128-CFB for its children). Its handle.
fn storage_key(t: &mut dyn Transport) -> Result<u32> {
    let mut c = Command::new(ST_SESSIONS, CC_CREATE_PRIMARY);
    c.u32(RH_OWNER);
    c.password();
    // No authorization value and no data of our own.
    c.sized(&[0, 0, 0, 0]);
    let mut public = Command(Vec::new());
    public.u16(ALG_ECC);
    public.u16(ALG_SHA256);
    // fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, restricted, decrypt.
    public.u32(1 << 1 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 10 | 1 << 16 | 1 << 17);
    public.u16(0);
    public.u16(ALG_AES);
    public.u16(128);
    public.u16(ALG_CFB);
    public.u16(ALG_NULL);
    public.u16(ECC_NIST_P256);
    public.u16(ALG_NULL);
    public.u16(0);
    public.u16(0);
    c.sized(&public.0);
    c.u16(0);
    c.u32(0);
    c.run(t)?.u32()
}

/// A session of `kind` (a policy session, or a trial one that only computes a policy's
/// digest). Its handle.
fn start_session(t: &mut dyn Transport, kind: u8) -> Result<u32> {
    let mut c = Command::new(ST_NO_SESSIONS, CC_START_AUTH_SESSION);
    c.u32(RH_NULL);
    c.u32(RH_NULL);
    // The caller's nonce: nothing is keyed by it in these sessions, but it must be there.
    c.sized(&[0x50; 16]);
    c.u16(0);
    c.u8(kind);
    c.u16(ALG_NULL);
    c.u16(ALG_SHA256);
    c.run(t)?.u32()
}

/// Add "these PCRs have the values they have now" to a session's policy; or, with
/// `values` (their digest, [`pcr_digest`]), "the values with this digest": checked in a
/// policy session, taken as said in a trial one (how a policy for the next start's
/// measurements is computed before they exist).
fn policy_pcr(t: &mut dyn Transport, session: u32, pcrs: u32, values: Option<&[u8; 32]>) -> Result<()> {
    let mut c = Command::new(ST_NO_SESSIONS, CC_POLICY_PCR);
    c.u32(session);
    match values {
        Some(d) => c.sized(d),
        None => c.u16(0),
    }
    c.selection(pcrs);
    c.run(t).map(|_| ())
}

/// Add "the counter reads `value`" to a session's policy (compared in a policy session,
/// taken as said in a trial one).
fn policy_counter(t: &mut dyn Transport, session: u32, value: u64) -> Result<()> {
    let mut c = Command::new(ST_SESSIONS, CC_POLICY_NV);
    c.u32(COUNTER);
    c.u32(COUNTER);
    c.u32(session);
    c.password();
    c.sized(&value.to_be_bytes());
    c.u16(0);
    // TPM_EO_EQ.
    c.u16(0);
    c.run(t).map(|_| ())
}

/// The values of PCRs `pcrs` (SHA-256 bank), lowest first. At most eight a call.
pub fn pcr_read(t: &mut dyn Transport, pcrs: u32) -> Result<Vec<[u8; 32]>> {
    let mut c = Command::new(ST_NO_SESSIONS, CC_PCR_READ);
    c.selection(pcrs);
    let mut a = c.run(t)?;
    let _update_counter = a.u32()?;
    // The selection as the TPM took it: one bank, the same bits.
    if a.u32()? != 1 || a.u16()? != ALG_SHA256 {
        return Err(Error::Malformed);
    }
    let n = a.take(1)?[0] as usize;
    let mut bits = [0u8; 4];
    bits[..n.min(4)].copy_from_slice(&a.take(n)?[..n.min(4)]);
    if u32::from_le_bytes(bits) != pcrs {
        return Err(Error::Malformed);
    }
    let count = a.u32()? as usize;
    if count != pcrs.count_ones() as usize {
        return Err(Error::Malformed);
    }
    (0..count).map(|_| a.sized()?.try_into().map_err(|_| Error::Malformed)).collect()
}

/// What the counter reads; None when there is none on this TPM (never made, or made and
/// never counted).
pub fn counter_read(t: &mut dyn Transport) -> Result<Option<u64>> {
    let mut c = Command::new(ST_SESSIONS, CC_NV_READ);
    c.u32(COUNTER);
    c.u32(COUNTER);
    c.password();
    c.u16(8);
    c.u16(0);
    match c.run(t) {
        Ok(mut a) => {
            let _parameters = a.u32()?;
            let v = a.sized()?;
            Ok(Some(u64::from_be_bytes(v.try_into().map_err(|_| Error::Malformed)?)))
        }
        // No such index (a handle error on the first handle), or one never written.
        Err(Error::Tpm(code)) if code & 0xFF == 0x8B || code == RC_NV_UNINITIALIZED => Ok(None),
        Err(e) => Err(e),
    }
}

/// Move the counter on by one; what it reads then. Made first if the TPM has none (which
/// needs the owner's authorization to be empty: an `Error::Tpm` otherwise). A counter
/// only counts up, and a new one starts above every value a counter of this TPM ever had.
pub fn counter_increment(t: &mut dyn Transport) -> Result<u64> {
    let increment = |t: &mut dyn Transport| {
        let mut c = Command::new(ST_SESSIONS, CC_NV_INCREMENT);
        c.u32(COUNTER);
        c.u32(COUNTER);
        c.password();
        c.run(t).map(|_| ())
    };
    if let Err(first) = increment(t) {
        let mut c = Command::new(ST_SESSIONS, CC_NV_DEFINE_SPACE);
        c.u32(RH_OWNER);
        c.password();
        // No authorization value: reading and counting are open, a counter gives nothing away.
        c.u16(0);
        let mut public = Command(Vec::new());
        public.u32(COUNTER);
        public.u16(ALG_SHA256);
        // AUTHWRITE, a counter (type 1 in bits 4..7), AUTHREAD, NO_DA.
        public.u32(1 << 2 | 1 << 4 | 1 << 18 | 1 << 25);
        public.u16(0);
        public.u16(8);
        c.sized(&public.0);
        c.run(t).map_err(|_| first)?;
        increment(t)?;
    }
    counter_read(t)?.ok_or(Error::Malformed)
}

/// Seal `secret` (at most 128 bytes) to this TPM while PCRs `pcrs` (a bit per PCR of the
/// SHA-256 bank) have the values they have now.
pub fn seal(t: &mut dyn Transport, secret: &[u8], pcrs: u32) -> Result<Sealed> {
    seal_to(t, secret, pcrs, None, None)
}

/// [`seal`], to the PCR values with digest `values` instead of the current ones (the next
/// start's, [`pcr_digest`]), and, with `counter`, only while the TPM's counter reads that.
pub fn seal_to(t: &mut dyn Transport, secret: &[u8], pcrs: u32, values: Option<&[u8; 32]>, counter: Option<u64>) -> Result<Sealed> {
    // The policy's digest, from a trial session (over the current values, or those said).
    let trial = start_session(t, SE_TRIAL)?;
    let digest = policy_pcr(t, trial, pcrs, values).and_then(|_| counter.map_or(Ok(()), |n| policy_counter(t, trial, n))).and_then(|_| {
        let mut c = Command::new(ST_NO_SESSIONS, CC_POLICY_GET_DIGEST);
        c.u32(trial);
        c.run(t)?.sized()
    });
    flush(t, trial);
    let digest = digest?;
    let parent = storage_key(t)?;
    let made = (|| {
        let mut c = Command::new(ST_SESSIONS, CC_CREATE);
        c.u32(parent);
        c.password();
        // No authorization value (the policy is the only way in), and the secret.
        let mut sensitive = Command(Vec::new());
        sensitive.u16(0);
        sensitive.sized(secret);
        c.sized(&sensitive.0);
        let mut public = Command(Vec::new());
        public.u16(ALG_KEYEDHASH);
        public.u16(ALG_SHA256);
        // fixedTPM, fixedParent, noDA; not userWithAuth: only the policy unseals.
        public.u32(1 << 1 | 1 << 4 | 1 << 10);
        public.sized(&digest);
        public.u16(ALG_NULL);
        public.u16(0);
        c.sized(&public.0);
        c.u16(0);
        c.u32(0);
        let mut a = c.run(t)?;
        let _parameters = a.u32()?;
        let private = a.sized()?;
        let public = a.sized()?;
        Ok(Sealed { pcrs, public, private, counter })
    })();
    flush(t, parent);
    made
}

/// The secret of `sealed`, if this is the TPM it was sealed to and its PCRs are as they
/// were. `Error::Tpm(RC_POLICY_FAIL)` (or `RC_VALUE_PCR`) when they are not.
pub fn unseal(t: &mut dyn Transport, sealed: &Sealed) -> Result<Vec<u8>> {
    let parent = storage_key(t)?;
    let loaded = (|| {
        let mut c = Command::new(ST_SESSIONS, CC_LOAD);
        c.u32(parent);
        c.password();
        c.sized(&sealed.private);
        c.sized(&sealed.public);
        c.run(t)?.u32()
    })();
    flush(t, parent);
    let object = loaded?;
    let secret = (|| {
        let session = start_session(t, SE_POLICY)?;
        let got = policy_pcr(t, session, sealed.pcrs, None).and_then(|_| sealed.counter.map_or(Ok(()), |n| policy_counter(t, session, n))).and_then(|_| {
            let mut c = Command::new(ST_SESSIONS, CC_UNSEAL);
            c.u32(object);
            c.session(session);
            let mut a = c.run(t)?;
            let _parameters = a.u32()?;
            a.sized()
        });
        // The session ends with a successful Unseal (it was not asked to continue).
        if got.is_err() {
            flush(t, session);
        }
        got
    })();
    flush(t, object);
    secret
}

/// Extend PCR `index` of the SHA-256 bank with `digest` (what a boot stage does with what
/// it measures; here for tests, and to close the unlock after use).
pub fn extend(t: &mut dyn Transport, index: u32, digest: &[u8; 32]) -> Result<()> {
    let mut c = Command::new(ST_SESSIONS, CC_PCR_EXTEND);
    c.u32(index);
    c.password();
    c.u32(1);
    c.u16(ALG_SHA256);
    c.0.extend_from_slice(digest);
    c.run(t).map(|_| ())
}

/// What [`close`] extends a PCR with: nothing measured, a fixed word.
pub const CLOSED: [u8; 32] = *b"PrismOS: unsealed, closed (M5 A)";

/// Close what was sealed to `pcrs` until the machine is reset: extend the lowest of those
/// PCRs, so that the policy of every such seal fails from here on (security review 4, M5:
/// the secret is unsealed once a start, by init; what runs later, a driver that reaches
/// the TPM's registers and reads the slot from the boot partition, gets a policy
/// failure). A reset puts the PCRs back to what the firmware measures. To be called
/// after the unseal, and after a seal (which is made over the values before this).
pub fn close(t: &mut dyn Transport, pcrs: u32) -> Result<()> {
    if pcrs == 0 {
        return Ok(());
    }
    extend(t, pcrs.trailing_zeros(), &CLOSED)
}

impl Sealed {
    /// As text for the unlock record: `<pcrs hex> <public hex> <private hex>`, and
    /// `n<counter>` when the policy names the counter.
    pub fn to_text(&self) -> String {
        let hex = |b: &[u8]| b.iter().map(|x| alloc::format!("{x:02x}")).collect::<String>();
        let counter = self.counter.map(|n| alloc::format!(" n{n}")).unwrap_or_default();
        alloc::format!("{:x} {} {}{counter}", self.pcrs, hex(&self.public), hex(&self.private))
    }

    pub fn from_text(text: &str) -> Option<Sealed> {
        let unhex = |s: &str| -> Option<Vec<u8>> {
            if s.len() % 2 != 0 {
                return None;
            }
            (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
        };
        let mut words = text.split_whitespace();
        let pcrs = u32::from_str_radix(words.next()?, 16).ok()?;
        let (public, private) = (unhex(words.next()?)?, unhex(words.next()?)?);
        let counter = match words.next() {
            Some(w) => Some(w.strip_prefix('n')?.parse().ok()?),
            None => None,
        };
        (words.next().is_none() && !public.is_empty() && !private.is_empty()).then_some(Sealed { pcrs, public, private, counter })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip() {
        let s = Sealed { pcrs: 1 << 7 | 1, public: alloc::vec![1, 2, 0xFE], private: alloc::vec![9; 40], counter: None };
        assert_eq!(s.to_text().split_whitespace().count(), 3, "a slot without a counter reads as it always did");
        assert_eq!(Sealed::from_text(&s.to_text()), Some(s.clone()));
        let n = Sealed { counter: Some(41), ..s };
        assert!(n.to_text().ends_with(" n41"));
        assert_eq!(Sealed::from_text(&n.to_text()), Some(n));
        assert_eq!(Sealed::from_text("81 0102 03 41"), None);
        assert_eq!(Sealed::from_text("81 0102 03 n41 x"), None);
        assert_eq!(Sealed::from_text("81 0102"), None);
        assert_eq!(Sealed::from_text("zz 01 02"), None);
    }

    /// PCR 9 of a measured start and the digest a policy names, against values worked
    /// out by hand with another SHA-256 (Python's hashlib).
    #[test]
    fn measurements_are_the_extends_of_the_files_digests() {
        let d = |s: &[u8]| sha256(&[s]);
        assert_eq!(sha256(&[b"abc"])[..4], [0xba, 0x78, 0x16, 0xbf]);
        // extend(0, H("loader")) then H("kernel"): each step is SHA-256(pcr || digest).
        let one = sha256(&[&[0u8; 32], &d(b"loader")]);
        let two = sha256(&[&one, &d(b"kernel")]);
        assert_eq!(measured(&[d(b"loader"), d(b"kernel")]), two);
        assert_eq!(measured(&[]), [0u8; 32], "nothing measured: the PCR as the firmware left it");
        assert_ne!(measured(&[d(b"loader"), d(b"kernel")]), measured(&[d(b"kernel"), d(b"loader")]), "the order counts");
        assert_eq!(pcr_digest(&[[1; 32], [2; 32]]), sha256(&[&[1; 32], &[2; 32]]));
    }

    /// The commands of the counter and of a PCR read, byte for byte (TPM 2.0 Part 3).
    #[test]
    fn counter_and_pcr_commands() {
        struct Script(Vec<Vec<u8>>, Vec<Vec<u8>>);
        impl Transport for Script {
            fn transact(&mut self, command: &[u8]) -> core::result::Result<Vec<u8>, String> {
                self.1.push(command.to_vec());
                Ok(self.0.remove(0))
            }
        }
        let ok = |body: &[u8], sessions: bool| {
            let mut a = alloc::vec![0x80, if sessions { 2 } else { 1 }, 0, 0, 0, 0, 0, 0, 0, 0];
            a.extend_from_slice(body);
            let n = a.len() as u32;
            a[2..6].copy_from_slice(&n.to_be_bytes());
            a
        };
        // PCR_Read of 0 and 9: update counter, one selection (SHA-256, 3 bytes), two digests.
        let mut body = alloc::vec![0, 0, 0, 7, 0, 0, 0, 1, 0, 0x0B, 3, 0x01, 0x02, 0x00, 0, 0, 0, 2];
        for v in [0xAAu8, 0xBB] {
            body.extend_from_slice(&[0, 32]);
            body.extend_from_slice(&[v; 32]);
        }
        let mut t = Script(alloc::vec![ok(&body, false)], Vec::new());
        assert_eq!(pcr_read(&mut t, 1 | 1 << 9), Ok(alloc::vec![[0xAA; 32], [0xBB; 32]]));
        assert_eq!(t.1[0], [0x80, 1, 0, 0, 0, 20, 0, 0, 1, 0x7E, 0, 0, 0, 1, 0, 0x0B, 3, 0x01, 0x02, 0x00]);
        // NV_Read: parameter size, then the eight bytes.
        let mut t = Script(alloc::vec![ok(&[0, 0, 0, 10, 0, 8, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 1, 0, 0], true)], Vec::new());
        assert_eq!(counter_read(&mut t), Ok(Some(42)));
        let c = &t.1[0];
        assert_eq!(&c[6..10], &CC_NV_READ.to_be_bytes());
        assert_eq!(&c[10..18], &[0x01, 0x80, 0x50, 0x52, 0x01, 0x80, 0x50, 0x52], "authorized by the index itself");
        assert_eq!(&c[c.len() - 4..], &[0, 8, 0, 0], "eight bytes from offset 0");
        // No counter yet: a handle error (0x18B), or made and never counted.
        for code in [0x18Bu32, RC_NV_UNINITIALIZED] {
            let mut refusal = alloc::vec![0x80, 1, 0, 0, 0, 10];
            refusal.extend_from_slice(&code.to_be_bytes());
            let mut t = Script(alloc::vec![refusal], Vec::new());
            assert_eq!(counter_read(&mut t), Ok(None));
        }
        // An increment that finds no counter makes one, counts, and reads it.
        let no = alloc::vec![0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x8B];
        let empty = ok(&[0, 0, 0, 0, 0, 0, 1, 0, 0], true);
        let mut t = Script(alloc::vec![no, empty.clone(), empty, ok(&[0, 0, 0, 10, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0], true)], Vec::new());
        assert_eq!(counter_increment(&mut t), Ok(1));
        let codes: Vec<u32> = t.1.iter().map(|c| u32::from_be_bytes(c[6..10].try_into().unwrap())).collect();
        assert_eq!(codes, [CC_NV_INCREMENT, CC_NV_DEFINE_SPACE, CC_NV_INCREMENT, CC_NV_READ]);
        // The definition: the owner authorizes; the public area names the index, SHA-256,
        // a counter that anyone reads and counts, eight bytes.
        let define = &t.1[1];
        assert_eq!(&define[10..14], &RH_OWNER.to_be_bytes());
        assert_eq!(&define[define.len() - 16..], &[0, 14, 0x01, 0x80, 0x50, 0x52, 0, 0x0B, 0x02, 0x04, 0x00, 0x14, 0, 0, 0, 8]);
    }

    /// `close` extends the lowest PCR of the set, once, with the fixed word (M5).
    #[test]
    fn close_extends_the_lowest_pcr_of_the_seal() {
        struct Kept(Vec<Vec<u8>>);
        impl Transport for Kept {
            fn transact(&mut self, command: &[u8]) -> core::result::Result<Vec<u8>, String> {
                self.0.push(command.to_vec());
                // An answer with a session area: tag, size, code 0, parameter size 0, an empty acknowledgement.
                Ok(alloc::vec![0x80, 2, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            }
        }
        let mut t = Kept(Vec::new());
        assert_eq!(close(&mut t, 1 << 4 | 1 << 7), Ok(()));
        assert_eq!(t.0.len(), 1);
        let c = &t.0[0];
        assert_eq!(&c[6..10], &CC_PCR_EXTEND.to_be_bytes(), "PCR_Extend");
        assert_eq!(&c[10..14], &4u32.to_be_bytes(), "the lowest PCR of the set");
        assert_eq!(&c[c.len() - 32..], &CLOSED);
        // Nothing sealed to no PCR: nothing to close, nothing sent.
        assert_eq!(close(&mut t, 0), Ok(()));
        assert_eq!(t.0.len(), 1);
    }

    #[test]
    fn commands_are_sized_and_answers_checked() {
        struct Fixed(Vec<u8>, Vec<u8>);
        impl Transport for Fixed {
            fn transact(&mut self, command: &[u8]) -> core::result::Result<Vec<u8>, String> {
                self.1 = command.to_vec();
                Ok(self.0.clone())
            }
        }
        // GetRandom(4): an answer of four bytes.
        let mut t = Fixed(alloc::vec![0x80, 1, 0, 0, 0, 16, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4], Vec::new());
        assert_eq!(random(&mut t, 4), Ok(alloc::vec![1, 2, 3, 4]));
        assert_eq!(t.1, [0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x7B, 0, 4]);
        // A response code is an error; a wrong length is malformed.
        t.0 = alloc::vec![0x80, 1, 0, 0, 0, 10, 0, 0, 9, 0x9D];
        assert_eq!(random(&mut t, 4), Err(Error::Tpm(RC_POLICY_FAIL)));
        t.0 = alloc::vec![0x80, 1, 0, 0, 0, 99, 0, 0, 0, 0];
        assert_eq!(random(&mut t, 4), Err(Error::Malformed));
    }
}
