//! SMB2/3 client, sans I/O: the message encoders and decoders of [MS-SMB2] and the
//! session state (`Session`) that a transport drives. The share service (`sharefsd`)
//! connects a TCP stream from `netd` and calls `Session` for each exchange; this crate
//! never touches the network, so its codec runs in host tests.
//!
//! Scope (stage R1/R2 of the cloud-store proposal): dialects 2.0.2 to 3.0.2, one
//! connection, one session (anonymous or guest, raw NTLMSSP), one tree, unsigned and
//! unencrypted. Reads and writes are bounded by the server's advertised sizes, with
//! credit charges for the large ones.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

// --- wire helpers --------------------------------------------------------------------------

pub(crate) fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
pub(crate) fn get_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
pub(crate) fn get_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn get_u64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// UTF-16LE, as every SMB2 name travels.
pub fn utf16(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        put_u16(&mut out, u);
    }
    out
}

pub fn from_utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

/// A share-relative path with forward slashes to the wire form (backslashes, no leading
/// separator).
pub fn wire_path(path: &str) -> String {
    path.trim_matches('/').replace('/', "\\")
}

// --- constants -----------------------------------------------------------------------------

pub const HEADER_SIZE: usize = 64;
pub const PROTOCOL_ID: [u8; 4] = [0xFE, b'S', b'M', b'B'];

pub mod cmd {
    pub const NEGOTIATE: u16 = 0;
    pub const SESSION_SETUP: u16 = 1;
    pub const LOGOFF: u16 = 2;
    pub const TREE_CONNECT: u16 = 3;
    pub const TREE_DISCONNECT: u16 = 4;
    pub const CREATE: u16 = 5;
    pub const CLOSE: u16 = 6;
    pub const FLUSH: u16 = 7;
    pub const READ: u16 = 8;
    pub const WRITE: u16 = 9;
    pub const ECHO: u16 = 13;
    pub const QUERY_DIRECTORY: u16 = 14;
    pub const QUERY_INFO: u16 = 16;
    pub const SET_INFO: u16 = 17;
}

pub mod status {
    pub const SUCCESS: u32 = 0;
    pub const PENDING: u32 = 0x0000_0103;
    pub const MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
    pub const NO_MORE_FILES: u32 = 0x8000_0006;
    pub const END_OF_FILE: u32 = 0xC000_0011;
    pub const NO_SUCH_FILE: u32 = 0xC000_000F;
    pub const OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
    pub const OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
    pub const OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const LOGON_FAILURE: u32 = 0xC000_006D;
    pub const BAD_NETWORK_NAME: u32 = 0xC000_00CC;
    pub const NOT_A_DIRECTORY: u32 = 0xC000_0103;
    pub const FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
    pub const DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
    pub const SHARING_VIOLATION: u32 = 0xC000_0043;
    pub const NOT_SUPPORTED: u32 = 0xC000_00BB;
    pub const INVALID_PARAMETER: u32 = 0xC000_000D;
    pub const USER_SESSION_DELETED: u32 = 0xC000_0203;
    pub const NETWORK_NAME_DELETED: u32 = 0xC000_00C9;
}

pub mod dialect {
    pub const SMB2_0_2: u16 = 0x0202;
    pub const SMB2_1: u16 = 0x0210;
    pub const SMB3_0: u16 = 0x0300;
    pub const SMB3_0_2: u16 = 0x0302;
}

/// File access, attributes and create options used by this client ([MS-SMB2] 2.2.13).
pub mod access {
    pub const FILE_READ_DATA: u32 = 0x0000_0001;
    pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub const FILE_READ_EA: u32 = 0x0000_0008;
    pub const FILE_WRITE_EA: u32 = 0x0000_0010;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    pub const DELETE: u32 = 0x0001_0000;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
    pub const FILE_TRAVERSE: u32 = 0x0000_0020;
    pub const READ: u32 = FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    pub const WRITE: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    pub const LIST: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;

    pub const SHARE_READ: u32 = 1;
    pub const SHARE_WRITE: u32 = 2;
    pub const SHARE_DELETE: u32 = 4;
    pub const SHARE_ALL: u32 = 7;

    pub const ATTR_READONLY: u32 = 0x01;
    pub const ATTR_DIRECTORY: u32 = 0x10;
    pub const ATTR_NORMAL: u32 = 0x80;

    pub const SUPERSEDE: u32 = 0;
    pub const OPEN: u32 = 1;
    pub const CREATE: u32 = 2;
    pub const OPEN_IF: u32 = 3;
    pub const OVERWRITE: u32 = 4;
    pub const OVERWRITE_IF: u32 = 5;

    pub const OPT_DIRECTORY_FILE: u32 = 0x0000_0001;
    pub const OPT_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    pub const OPT_DELETE_ON_CLOSE: u32 = 0x0000_1000;
}

// --- errors ------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A reply the codec could not read (too short, wrong structure size, bad offsets).
    Malformed(&'static str),
    /// The server answered with an NT status other than success.
    Status(u32),
    /// The reply does not belong to the request (message id or command differ).
    Mismatch,
    /// The server offered nothing this client speaks.
    NoDialect,
    /// A request larger than the server allows.
    TooLarge,
    /// The session or tree is not set up for this operation.
    State(&'static str),
}

pub type Result<T> = core::result::Result<T, Error>;

/// The NT status of an error, where it carries one.
pub fn nt_status(e: &Error) -> Option<u32> {
    match e {
        Error::Status(s) => Some(*s),
        _ => None,
    }
}

// --- header ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    pub credit_charge: u16,
    pub status: u32,
    pub command: u16,
    pub credits: u16,
    pub flags: u32,
    pub next_command: u32,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub async_id: u64,
}

pub const FLAG_SERVER_TO_REDIR: u32 = 0x1;
pub const FLAG_ASYNC: u32 = 0x2;
pub const FLAG_RELATED: u32 = 0x4;
pub const FLAG_SIGNED: u32 = 0x8;

impl Header {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&PROTOCOL_ID);
        put_u16(out, HEADER_SIZE as u16);
        put_u16(out, self.credit_charge);
        put_u32(out, self.status);
        put_u16(out, self.command);
        put_u16(out, self.credits);
        put_u32(out, self.flags);
        put_u32(out, self.next_command);
        put_u64(out, self.message_id);
        if self.flags & FLAG_ASYNC != 0 {
            put_u64(out, self.async_id);
        } else {
            put_u32(out, 0); // process id (reserved)
            put_u32(out, self.tree_id);
        }
        put_u64(out, self.session_id);
        out.extend_from_slice(&[0u8; 16]); // signature
    }

    pub fn decode(b: &[u8]) -> Result<Header> {
        if b.len() < HEADER_SIZE || b[..4] != PROTOCOL_ID {
            return Err(Error::Malformed("header"));
        }
        if get_u16(b, 4) != Some(HEADER_SIZE as u16) {
            return Err(Error::Malformed("header size"));
        }
        let flags = get_u32(b, 16).unwrap();
        let (tree_id, async_id) = if flags & FLAG_ASYNC != 0 {
            (0, get_u64(b, 32).unwrap())
        } else {
            (get_u32(b, 36).unwrap(), 0)
        };
        Ok(Header {
            credit_charge: get_u16(b, 6).unwrap(),
            status: get_u32(b, 8).unwrap(),
            command: get_u16(b, 12).unwrap(),
            credits: get_u16(b, 14).unwrap(),
            flags,
            next_command: get_u32(b, 20).unwrap(),
            message_id: get_u64(b, 24).unwrap(),
            tree_id,
            session_id: get_u64(b, 40).unwrap(),
            async_id,
        })
    }
}

/// The NetBIOS session service framing every SMB2 message travels in over TCP port 445:
/// a zero byte and a 24-bit big-endian length.
pub fn frame(message: &[u8]) -> Vec<u8> {
    let n = message.len();
    let mut out = Vec::with_capacity(n + 4);
    out.extend_from_slice(&[0, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    out.extend_from_slice(message);
    out
}

/// The length of the message that follows a 4-byte transport header, if complete.
pub fn frame_len(head: &[u8]) -> Option<usize> {
    if head.len() < 4 || head[0] != 0 {
        return None;
    }
    Some(((head[1] as usize) << 16) | ((head[2] as usize) << 8) | head[3] as usize)
}

pub mod ntlm;

/// Who to log in as. An empty user is an anonymous session (the server's guest account
/// where the share allows guests); a user the server does not know is mapped to guest by
/// Samba's `map to guest = bad user`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub domain: String,
    pub password: String,
    pub workstation: String,
}

// --- replies -------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Negotiated {
    pub dialect: u16,
    pub security_mode: u16,
    pub capabilities: u32,
    pub max_transact: u32,
    pub max_read: u32,
    pub max_write: u32,
    pub system_time: u64,
    pub server_guid: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileId {
    pub persistent: u64,
    pub volatile: u64,
}

impl FileId {
    fn encode(&self, out: &mut Vec<u8>) {
        put_u64(out, self.persistent);
        put_u64(out, self.volatile);
    }
}

/// What a CREATE reply says about the opened file.
#[derive(Debug, Clone, Default)]
pub struct Opened {
    pub id: FileId,
    pub create_action: u32,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub attributes: u32,
}

impl Opened {
    pub fn is_directory(&self) -> bool {
        self.attributes & access::ATTR_DIRECTORY != 0
    }
}

/// One entry of a directory listing (FileDirectoryInformation).
#[derive(Debug, Clone, Default)]
pub struct DirEntry {
    pub name: String,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub end_of_file: u64,
    pub allocation_size: u64,
    pub attributes: u32,
}

impl DirEntry {
    pub fn is_directory(&self) -> bool {
        self.attributes & access::ATTR_DIRECTORY != 0
    }
}

/// Windows FILETIME (100 ns since 1601) to Unix seconds and nanoseconds.
pub fn filetime_to_unix(ft: u64) -> (i64, u32) {
    const EPOCH_DIFF: i64 = 116_444_736_000_000_000;
    let t = ft as i64 - EPOCH_DIFF;
    (t.div_euclid(10_000_000), (t.rem_euclid(10_000_000) * 100) as u32)
}

pub fn unix_to_filetime(secs: i64, nanos: u32) -> u64 {
    const EPOCH_DIFF: i64 = 116_444_736_000_000_000;
    (secs * 10_000_000 + nanos as i64 / 100 + EPOCH_DIFF) as u64
}

// --- session -----------------------------------------------------------------------------------

/// FileFsFullSizeInformation: a volume's size in allocation units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsSize {
    pub total_units: u64,
    pub caller_available_units: u64,
    pub actual_available_units: u64,
    pub sectors_per_unit: u32,
    pub bytes_per_sector: u32,
}

impl FsSize {
    pub fn unit_bytes(&self) -> u64 {
        self.sectors_per_unit as u64 * self.bytes_per_sector as u64
    }
    pub fn total_bytes(&self) -> u64 {
        self.total_units.saturating_mul(self.unit_bytes())
    }
    /// Free to this user (quota applied), as statfs's f_bavail.
    pub fn available_bytes(&self) -> u64 {
        self.caller_available_units.saturating_mul(self.unit_bytes())
    }
    pub fn free_bytes(&self) -> u64 {
        self.actual_available_units.saturating_mul(self.unit_bytes())
    }
}

/// Which exchange a request belongs to, so the reply is decoded accordingly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    Negotiate,
    SessionSetup,
    TreeConnect,
    Create,
    Close,
    Read,
    Write,
    QueryDirectory,
    SetInfo,
    QueryInfo,
    Flush,
    Echo,
    Logoff,
    TreeDisconnect,
    /// CREATE and CLOSE compounded (`create_close_request`).
    CreateClose,
}

/// The file id a related compound's later commands name: "the one the CREATE opened".
const RELATED_FILE: FileId = FileId { persistent: u64::MAX, volatile: u64::MAX };

/// One SMB2 connection's state. The transport sends what `*_request` returns (already
/// framed for TCP) and hands the whole reply message (without the 4-byte transport
/// header) to the matching `on_*` method.
#[derive(Debug, Default)]
pub struct Session {
    pub negotiated: Negotiated,
    pub session_id: u64,
    pub tree_id: u32,
    /// Flags of the SESSION_SETUP reply: 1 = guest, 2 = anonymous (null session).
    pub session_flags: u16,
    next_message_id: u64,
    credits: u32,
    pending: Option<(u64, u16, Pending)>,
    client_guid: [u8; 16],
    /// A compound whose CREATE reply came alone: its result, while the CLOSE reply is read.
    compound_create: Option<Result<Opened>>,
}

const CREDITS_WANTED: u16 = 64;

impl Session {
    pub fn new(client_guid: [u8; 16]) -> Session {
        Session { credits: 1, client_guid, ..Default::default() }
    }

    pub fn credits(&self) -> u32 {
        self.credits
    }

    /// Credits a request of `bytes` needs (one per 64 KiB, at least one).
    fn charge_for(&self, bytes: usize) -> u16 {
        if self.negotiated.dialect >= dialect::SMB2_1 && bytes > 65536 {
            bytes.div_ceil(65536) as u16
        } else {
            1
        }
    }

    fn start(&mut self, command: u16, charge: u16, pending: Pending) -> Result<Header> {
        if self.pending.is_some() {
            return Err(Error::State("a request is already outstanding"));
        }
        // Each message id is one credit; a charge of n uses ids message_id..message_id+n
        // (NEGOTIATE carries no charge field but still spends its id).
        let spend = charge.max(1) as u32;
        if spend > self.credits {
            return Err(Error::TooLarge);
        }
        let message_id = self.next_message_id;
        self.next_message_id += spend as u64;
        self.credits -= spend;
        self.pending = Some((message_id, command, pending));
        Ok(Header {
            credit_charge: if self.negotiated.dialect >= dialect::SMB2_1 { charge } else { 0 },
            command,
            credits: CREDITS_WANTED,
            message_id,
            tree_id: self.tree_id,
            session_id: self.session_id,
            ..Default::default()
        })
    }

    fn message(header: Header, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE + body.len());
        header.encode(&mut out);
        out.extend_from_slice(body);
        frame(&out)
    }

    /// Check a reply against the outstanding request and take its credits. Returns the
    /// header and the body (after the 64-byte header); an NT error status is an `Err`,
    /// except where the caller allows it (`accept` lists the statuses handled as data).
    fn take(&mut self, reply: &[u8], want: Pending, accept: &[u32]) -> Result<(Header, Vec<u8>)> {
        let h = Header::decode(reply)?;
        let Some((id, command, pending)) = self.pending else { return Err(Error::Mismatch) };
        if h.message_id != id || h.command != command || pending != want || h.flags & FLAG_SERVER_TO_REDIR == 0 {
            return Err(Error::Mismatch);
        }
        if h.status == status::PENDING && h.flags & FLAG_ASYNC != 0 {
            // An interim reply: the real one follows with the same message id. The
            // request's credits come with this one (MS-SMB2 3.3.4.2: the final reply of
            // an asynchronous request grants none); not taking them here lost them, and
            // under load, when the server answers most reads this way, the credits held
            // sank to one (VM 137's copy of the skydrive share, 2026-11-21).
            self.credits += h.credits as u32;
            return Err(Error::Status(status::PENDING));
        }
        self.pending = None;
        self.credits += h.credits as u32;
        if self.credits == 0 {
            self.credits = 1;
        }
        if h.status != status::SUCCESS && !accept.contains(&h.status) {
            return Err(Error::Status(h.status));
        }
        Ok((h, reply[HEADER_SIZE..].to_vec()))
    }

    /// True while the last reply was an interim STATUS_PENDING: read another message.
    pub fn outstanding(&self) -> bool {
        self.pending.is_some()
    }

    // --- NEGOTIATE ---

    pub fn negotiate_request(&mut self) -> Result<Vec<u8>> {
        let h = self.start(cmd::NEGOTIATE, 0, Pending::Negotiate)?;
        let dialects = [dialect::SMB2_0_2, dialect::SMB2_1, dialect::SMB3_0, dialect::SMB3_0_2];
        let mut b = Vec::new();
        put_u16(&mut b, 36);
        put_u16(&mut b, dialects.len() as u16);
        put_u16(&mut b, 1); // security mode: signing enabled (never required by us)
        put_u16(&mut b, 0);
        put_u32(&mut b, 0x0000_0001); // CAP_DFS (harmless); large MTU only with 2.1+ once negotiated
        b.extend_from_slice(&self.client_guid);
        put_u64(&mut b, 0); // client start time
        for d in dialects {
            put_u16(&mut b, d);
        }
        Ok(Self::message(h, &b))
    }

    pub fn on_negotiate(&mut self, reply: &[u8]) -> Result<&Negotiated> {
        let (_, b) = self.take(reply, Pending::Negotiate, &[])?;
        if get_u16(&b, 0) != Some(65) {
            return Err(Error::Malformed("negotiate"));
        }
        let d = get_u16(&b, 4).unwrap();
        if ![dialect::SMB2_0_2, dialect::SMB2_1, dialect::SMB3_0, dialect::SMB3_0_2].contains(&d) {
            return Err(Error::NoDialect);
        }
        let mut guid = [0u8; 16];
        guid.copy_from_slice(b.get(8..24).ok_or(Error::Malformed("negotiate"))?);
        self.negotiated = Negotiated {
            dialect: d,
            security_mode: get_u16(&b, 2).unwrap(),
            server_guid: guid,
            capabilities: get_u32(&b, 24).ok_or(Error::Malformed("negotiate"))?,
            max_transact: get_u32(&b, 28).ok_or(Error::Malformed("negotiate"))?,
            max_read: get_u32(&b, 32).ok_or(Error::Malformed("negotiate"))?,
            max_write: get_u32(&b, 36).ok_or(Error::Malformed("negotiate"))?,
            system_time: get_u64(&b, 40).ok_or(Error::Malformed("negotiate"))?,
        };
        Ok(&self.negotiated)
    }

    // --- SESSION_SETUP (anonymous) ---

    /// The first SESSION_SETUP (NTLMSSP NEGOTIATE). The reply carries the server's
    /// CHALLENGE and STATUS_MORE_PROCESSING_REQUIRED; `session_setup_finish` answers it.
    pub fn session_setup_request(&mut self) -> Result<Vec<u8>> {
        let h = self.start(cmd::SESSION_SETUP, 1, Pending::SessionSetup)?;
        Ok(Self::message(h, &Self::session_setup_body(&ntlm::negotiate())))
    }

    fn session_setup_body(token: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        put_u16(&mut b, 25);
        b.push(0); // flags
        b.push(1); // security mode: signing enabled
        put_u32(&mut b, 0x1); // CAP_DFS
        put_u32(&mut b, 0); // channel
        put_u16(&mut b, (HEADER_SIZE + 24) as u16);
        put_u16(&mut b, token.len() as u16);
        put_u64(&mut b, 0); // previous session id
        b.extend_from_slice(token);
        b
    }

    /// The server's CHALLENGE reply; returns the AUTHENTICATE request to send.
    /// `client_challenge` and `time` (Windows FILETIME) make the NTLMv2 response.
    pub fn session_setup_finish(&mut self, reply: &[u8], creds: &Credentials, client_challenge: [u8; 8], time: u64) -> Result<Vec<u8>> {
        let (h, b) = self.take(reply, Pending::SessionSetup, &[status::MORE_PROCESSING_REQUIRED])?;
        let token = Self::security_blob(&b)?;
        let Some(challenge) = ntlm::parse_challenge(token).filter(|_| h.status == status::MORE_PROCESSING_REQUIRED) else {
            return Err(Error::Malformed("session setup: no challenge"));
        };
        let auth = ntlm::authenticate(&challenge, &creds.user, &creds.domain, &creds.password, &creds.workstation, client_challenge, time);
        self.session_id = h.session_id;
        let h = self.start(cmd::SESSION_SETUP, 1, Pending::SessionSetup)?;
        Ok(Self::message(h, &Self::session_setup_body(&auth)))
    }

    fn security_blob(b: &[u8]) -> Result<&[u8]> {
        if get_u16(b, 0) != Some(9) {
            return Err(Error::Malformed("session setup"));
        }
        let off = get_u16(b, 4).unwrap() as usize;
        let len = get_u16(b, 6).unwrap() as usize;
        let start = off.checked_sub(HEADER_SIZE).ok_or(Error::Malformed("session setup offset"))?;
        b.get(start..start + len).ok_or(Error::Malformed("session setup blob"))
    }

    /// The final SESSION_SETUP reply: the session is up.
    pub fn on_session_setup(&mut self, reply: &[u8]) -> Result<()> {
        let (h, b) = self.take(reply, Pending::SessionSetup, &[])?;
        if get_u16(&b, 0) != Some(9) {
            return Err(Error::Malformed("session setup"));
        }
        self.session_id = h.session_id;
        self.session_flags = get_u16(&b, 2).unwrap();
        Ok(())
    }

    // --- TREE_CONNECT ---

    pub fn tree_connect_request(&mut self, server: &str, share: &str) -> Result<Vec<u8>> {
        if self.session_id == 0 {
            return Err(Error::State("no session"));
        }
        let h = self.start(cmd::TREE_CONNECT, 1, Pending::TreeConnect)?;
        let path = utf16(&alloc::format!("\\\\{server}\\{share}"));
        let mut b = Vec::new();
        put_u16(&mut b, 9);
        put_u16(&mut b, 0);
        put_u16(&mut b, (HEADER_SIZE + 8) as u16);
        put_u16(&mut b, path.len() as u16);
        b.extend_from_slice(&path);
        Ok(Self::message(h, &b))
    }

    /// Returns (share type: 1 disk, 2 pipe, 3 print; maximal access).
    pub fn on_tree_connect(&mut self, reply: &[u8]) -> Result<(u8, u32)> {
        let (h, b) = self.take(reply, Pending::TreeConnect, &[])?;
        if get_u16(&b, 0) != Some(16) {
            return Err(Error::Malformed("tree connect"));
        }
        self.tree_id = h.tree_id;
        Ok((b[2], get_u32(&b, 12).ok_or(Error::Malformed("tree connect"))?))
    }

    // --- CREATE / CLOSE ---

    /// Open or create `path` (share-relative, forward slashes).
    pub fn create_request(&mut self, path: &str, desired_access: u32, attributes: u32, share_access: u32, disposition: u32, options: u32) -> Result<Vec<u8>> {
        if self.tree_id == 0 {
            return Err(Error::State("no tree"));
        }
        let h = self.start(cmd::CREATE, 1, Pending::Create)?;
        Ok(Self::message(h, &Self::create_body(path, desired_access, attributes, share_access, disposition, options)))
    }

    fn create_body(path: &str, desired_access: u32, attributes: u32, share_access: u32, disposition: u32, options: u32) -> Vec<u8> {
        let name = utf16(&wire_path(path));
        let mut b = Vec::new();
        put_u16(&mut b, 57);
        b.push(0); // security flags
        b.push(0); // oplock level: none
        put_u32(&mut b, 2); // impersonation
        put_u64(&mut b, 0);
        put_u64(&mut b, 0);
        put_u32(&mut b, desired_access);
        put_u32(&mut b, attributes);
        put_u32(&mut b, share_access);
        put_u32(&mut b, disposition);
        put_u32(&mut b, options);
        put_u16(&mut b, (HEADER_SIZE + 56) as u16);
        put_u16(&mut b, name.len() as u16);
        put_u32(&mut b, 0);
        put_u32(&mut b, 0);
        if name.is_empty() {
            // The share root: the name is empty but the buffer must hold a byte.
            b.push(0);
        } else {
            b.extend_from_slice(&name);
        }
        b
    }

    pub fn on_create(&mut self, reply: &[u8]) -> Result<Opened> {
        let (_, b) = self.take(reply, Pending::Create, &[])?;
        Self::opened(&b)
    }

    fn opened(b: &[u8]) -> Result<Opened> {
        if get_u16(b, 0) != Some(89) || b.len() < 88 {
            return Err(Error::Malformed("create"));
        }
        Ok(Opened {
            create_action: get_u32(&b, 4).unwrap(),
            creation_time: get_u64(&b, 8).unwrap(),
            last_access_time: get_u64(&b, 16).unwrap(),
            last_write_time: get_u64(&b, 24).unwrap(),
            change_time: get_u64(&b, 32).unwrap(),
            allocation_size: get_u64(&b, 40).unwrap(),
            end_of_file: get_u64(&b, 48).unwrap(),
            attributes: get_u32(&b, 56).unwrap(),
            id: FileId { persistent: get_u64(&b, 64).unwrap(), volatile: get_u64(&b, 72).unwrap() },
        })
    }

    /// CREATE then CLOSE of what it opened, as one related compound: a file's attributes
    /// (or a directory made, or a file deleted on close) in one round trip instead of two.
    /// The CLOSE spends the next message id. `on_create_close` reads the reply, which the
    /// server may also send as two messages (then it answers `Status(PENDING)` after the
    /// first: read the next message and call it again).
    pub fn create_close_request(&mut self, path: &str, desired_access: u32, attributes: u32, share_access: u32, disposition: u32, options: u32) -> Result<Vec<u8>> {
        if self.tree_id == 0 {
            return Err(Error::State("no tree"));
        }
        if self.credits < 2 {
            return Err(Error::TooLarge);
        }
        let first = self.start(cmd::CREATE, 1, Pending::CreateClose)?;
        let mut create = Vec::new();
        first.encode(&mut create);
        create.extend_from_slice(&Self::create_body(path, desired_access, attributes, share_access, disposition, options));
        // Each compounded message starts 8-byte aligned; NextCommand is the distance.
        while create.len() % 8 != 0 {
            create.push(0);
        }
        let next = create.len() as u32;
        create[20..24].copy_from_slice(&next.to_le_bytes());
        let close = Header { message_id: first.message_id + 1, command: cmd::CLOSE, flags: FLAG_RELATED, ..first.clone() };
        self.next_message_id += 1;
        self.credits -= 1;
        close.encode(&mut create);
        create.extend_from_slice(&Self::close_body(RELATED_FILE));
        self.compound_create = None;
        Ok(frame(&create))
    }

    /// The CREATE's result (an error status if it failed: the CLOSE then fails with it).
    pub fn on_create_close(&mut self, reply: &[u8]) -> Result<Opened> {
        let Some((id, _, Pending::CreateClose)) = self.pending else { return Err(Error::Mismatch) };
        let mut at = 0;
        loop {
            let msg = reply.get(at..).ok_or(Error::Malformed("compound"))?;
            let h = Header::decode(msg)?;
            let len = if h.next_command != 0 { h.next_command as usize } else { msg.len() };
            let one = msg.get(..len).ok_or(Error::Malformed("compound"))?;
            if h.flags & FLAG_SERVER_TO_REDIR == 0 {
                return Err(Error::Mismatch);
            }
            if h.status == status::PENDING && h.flags & FLAG_ASYNC != 0 {
                // Interim: the final reply for this message id follows; the credits come
                // with this one (see `take`).
                self.credits += h.credits as u32;
            } else if self.compound_create.is_none() && h.message_id == id && h.command == cmd::CREATE {
                self.credits += h.credits as u32;
                self.compound_create = Some(if h.status == status::SUCCESS { Self::opened(&one[HEADER_SIZE..]) } else { Err(Error::Status(h.status)) });
            } else if self.compound_create.is_some() && h.message_id == id + 1 && h.command == cmd::CLOSE {
                self.credits += h.credits as u32;
                if self.credits == 0 {
                    self.credits = 1;
                }
                self.pending = None;
                let created = self.compound_create.take().unwrap();
                return match (created, h.status) {
                    (Ok(o), status::SUCCESS) => Ok(o),
                    (Ok(_), s) => Err(Error::Status(s)),
                    (Err(e), _) => Err(e),
                };
            } else {
                return Err(Error::Mismatch);
            }
            if h.next_command == 0 {
                // The rest comes in another message.
                return Err(Error::Status(status::PENDING));
            }
            at += len;
        }
    }

    pub fn close_request(&mut self, id: FileId) -> Result<Vec<u8>> {
        let h = self.start(cmd::CLOSE, 1, Pending::Close)?;
        Ok(Self::message(h, &Self::close_body(id)))
    }

    fn close_body(id: FileId) -> Vec<u8> {
        let mut b = Vec::new();
        put_u16(&mut b, 24);
        put_u16(&mut b, 0);
        put_u32(&mut b, 0);
        id.encode(&mut b);
        b
    }

    pub fn on_close(&mut self, reply: &[u8]) -> Result<()> {
        let (_, b) = self.take(reply, Pending::Close, &[])?;
        if get_u16(&b, 0) != Some(60) {
            return Err(Error::Malformed("close"));
        }
        Ok(())
    }

    // --- READ / WRITE ---

    /// Read up to `len` bytes at `offset`; `len` is clamped to the server's maximum.
    pub fn read_request(&mut self, id: FileId, offset: u64, len: u32) -> Result<Vec<u8>> {
        let len = len.min(self.negotiated.max_read.max(65536));
        let charge = self.charge_for(len as usize);
        let h = self.start(cmd::READ, charge, Pending::Read)?;
        let mut b = Vec::new();
        put_u16(&mut b, 49);
        b.push(0x50); // padding hint
        b.push(0); // flags
        put_u32(&mut b, len);
        put_u64(&mut b, offset);
        id.encode(&mut b);
        put_u32(&mut b, 0); // minimum count
        put_u32(&mut b, 0); // channel
        put_u32(&mut b, 0); // remaining bytes
        put_u16(&mut b, 0);
        put_u16(&mut b, 0);
        b.push(0); // buffer
        Ok(Self::message(h, &b))
    }

    /// The bytes read; empty at end of file.
    pub fn on_read(&mut self, reply: &[u8]) -> Result<Vec<u8>> {
        let (h, b) = self.take(reply, Pending::Read, &[status::END_OF_FILE])?;
        if h.status == status::END_OF_FILE {
            return Ok(Vec::new());
        }
        if get_u16(&b, 0) != Some(17) {
            return Err(Error::Malformed("read"));
        }
        let off = b[2] as usize;
        let len = get_u32(&b, 4).unwrap() as usize;
        let start = off.checked_sub(HEADER_SIZE).ok_or(Error::Malformed("read offset"))?;
        Ok(b.get(start..start + len).ok_or(Error::Malformed("read data"))?.to_vec())
    }

    pub fn write_request(&mut self, id: FileId, offset: u64, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > self.negotiated.max_write.max(65536) as usize {
            return Err(Error::TooLarge);
        }
        let charge = self.charge_for(data.len());
        let h = self.start(cmd::WRITE, charge, Pending::Write)?;
        let mut b = Vec::new();
        put_u16(&mut b, 49);
        put_u16(&mut b, (HEADER_SIZE + 48) as u16);
        put_u32(&mut b, data.len() as u32);
        put_u64(&mut b, offset);
        id.encode(&mut b);
        put_u32(&mut b, 0); // channel
        put_u32(&mut b, 0); // remaining
        put_u16(&mut b, 0);
        put_u16(&mut b, 0);
        put_u32(&mut b, 0); // flags
        b.extend_from_slice(data);
        Ok(Self::message(h, &b))
    }

    /// Bytes the server took.
    pub fn on_write(&mut self, reply: &[u8]) -> Result<u32> {
        let (_, b) = self.take(reply, Pending::Write, &[])?;
        if get_u16(&b, 0) != Some(17) {
            return Err(Error::Malformed("write"));
        }
        Ok(get_u32(&b, 4).unwrap())
    }

    pub fn flush_request(&mut self, id: FileId) -> Result<Vec<u8>> {
        let h = self.start(cmd::FLUSH, 1, Pending::Flush)?;
        let mut b = Vec::new();
        put_u16(&mut b, 24);
        put_u16(&mut b, 0);
        put_u32(&mut b, 0);
        id.encode(&mut b);
        Ok(Self::message(h, &b))
    }

    pub fn on_flush(&mut self, reply: &[u8]) -> Result<()> {
        self.take(reply, Pending::Flush, &[]).map(|_| ())
    }

    // --- QUERY_DIRECTORY ---

    /// List a directory open `id`; `restart` begins again from the first entry.
    pub fn query_directory_request(&mut self, id: FileId, restart: bool) -> Result<Vec<u8>> {
        // A reply buffer over 64 KiB is charged a credit per 64 KiB (2.1 and later; servers
        // refuse an undercharged request with INVALID_PARAMETER), within the credits held.
        let out_len = if self.negotiated.dialect >= dialect::SMB2_1 {
            self.negotiated.max_transact.clamp(65536, 1 << 20).min(self.credits.max(1) * 65536)
        } else {
            65536
        };
        let charge = self.charge_for(out_len as usize);
        let h = self.start(cmd::QUERY_DIRECTORY, charge, Pending::QueryDirectory)?;
        let pattern = utf16("*");
        let mut b = Vec::new();
        put_u16(&mut b, 33);
        b.push(1); // FileDirectoryInformation
        b.push(if restart { 1 } else { 0 });
        put_u32(&mut b, 0);
        id.encode(&mut b);
        put_u16(&mut b, (HEADER_SIZE + 32) as u16);
        put_u16(&mut b, pattern.len() as u16);
        put_u32(&mut b, out_len);
        b.extend_from_slice(&pattern);
        Ok(Self::message(h, &b))
    }

    /// The entries of one reply; `None` once the listing is exhausted.
    pub fn on_query_directory(&mut self, reply: &[u8]) -> Result<Option<Vec<DirEntry>>> {
        let (h, b) = self.take(reply, Pending::QueryDirectory, &[status::NO_MORE_FILES])?;
        if h.status == status::NO_MORE_FILES {
            return Ok(None);
        }
        if get_u16(&b, 0) != Some(9) {
            return Err(Error::Malformed("query directory"));
        }
        let off = get_u16(&b, 2).unwrap() as usize;
        let len = get_u32(&b, 4).unwrap() as usize;
        let start = off.checked_sub(HEADER_SIZE).ok_or(Error::Malformed("query directory offset"))?;
        let data = b.get(start..start + len).ok_or(Error::Malformed("query directory data"))?;
        let mut entries = Vec::new();
        let mut at = 0;
        loop {
            let e = data.get(at..).ok_or(Error::Malformed("directory entry"))?;
            if e.len() < 64 {
                return Err(Error::Malformed("directory entry"));
            }
            let next = get_u32(e, 0).unwrap() as usize;
            let name_len = get_u32(e, 60).unwrap() as usize;
            let name = e.get(64..64 + name_len).ok_or(Error::Malformed("directory name"))?;
            entries.push(DirEntry {
                name: from_utf16(name),
                creation_time: get_u64(e, 8).unwrap(),
                last_access_time: get_u64(e, 16).unwrap(),
                last_write_time: get_u64(e, 24).unwrap(),
                change_time: get_u64(e, 32).unwrap(),
                end_of_file: get_u64(e, 40).unwrap(),
                allocation_size: get_u64(e, 48).unwrap(),
                attributes: get_u32(e, 56).unwrap(),
            });
            if next == 0 {
                break;
            }
            at += next;
        }
        Ok(Some(entries))
    }

    // --- SET_INFO ---

    fn set_info_request(&mut self, id: FileId, class: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let h = self.start(cmd::SET_INFO, 1, Pending::SetInfo)?;
        let mut b = Vec::new();
        put_u16(&mut b, 33);
        b.push(1); // FILE info
        b.push(class);
        put_u32(&mut b, payload.len() as u32);
        put_u16(&mut b, (HEADER_SIZE + 32) as u16);
        put_u16(&mut b, 0);
        put_u32(&mut b, 0);
        id.encode(&mut b);
        b.extend_from_slice(payload);
        Ok(Self::message(h, &b))
    }

    /// Set the file's size (FileEndOfFileInformation).
    pub fn truncate_request(&mut self, id: FileId, size: u64) -> Result<Vec<u8>> {
        self.set_info_request(id, 20, &size.to_le_bytes())
    }

    /// Delete the file when its last handle closes (FileDispositionInformation).
    pub fn delete_on_close_request(&mut self, id: FileId) -> Result<Vec<u8>> {
        self.set_info_request(id, 13, &[1])
    }

    /// Rename to `path` (share-relative), replacing an existing file when `replace`.
    pub fn rename_request(&mut self, id: FileId, path: &str, replace: bool) -> Result<Vec<u8>> {
        let name = utf16(&wire_path(path));
        let mut p = Vec::new();
        p.push(if replace { 1 } else { 0 });
        p.extend_from_slice(&[0u8; 7]);
        put_u64(&mut p, 0); // root directory
        put_u32(&mut p, name.len() as u32);
        p.extend_from_slice(&name);
        self.set_info_request(id, 10, &p)
    }

    pub fn on_set_info(&mut self, reply: &[u8]) -> Result<()> {
        let (_, b) = self.take(reply, Pending::SetInfo, &[])?;
        if get_u16(&b, 0) != Some(2) {
            return Err(Error::Malformed("set info"));
        }
        Ok(())
    }

    // --- QUERY_INFO ---

    /// The volume's size and free space (SMB2_0_INFO_FILESYSTEM, FileFsFullSizeInformation)
    /// through any open on it, typically a directory.
    pub fn fs_full_size_request(&mut self, id: FileId) -> Result<Vec<u8>> {
        let h = self.start(cmd::QUERY_INFO, 1, Pending::QueryInfo)?;
        let mut b = Vec::new();
        put_u16(&mut b, 41);
        b.push(2); // SMB2_0_INFO_FILESYSTEM
        b.push(7); // FileFsFullSizeInformation
        put_u32(&mut b, 32); // output buffer length
        put_u16(&mut b, 0); // input buffer offset
        put_u16(&mut b, 0);
        put_u32(&mut b, 0); // input buffer length
        put_u32(&mut b, 0); // additional information
        put_u32(&mut b, 0); // flags
        id.encode(&mut b);
        b.push(0); // buffer
        Ok(Self::message(h, &b))
    }

    pub fn on_fs_full_size(&mut self, reply: &[u8]) -> Result<FsSize> {
        let (_, b) = self.take(reply, Pending::QueryInfo, &[])?;
        if get_u16(&b, 0) != Some(9) {
            return Err(Error::Malformed("query info"));
        }
        let off = get_u16(&b, 2).unwrap() as usize;
        let len = get_u32(&b, 4).unwrap() as usize;
        let start = off.checked_sub(HEADER_SIZE).ok_or(Error::Malformed("query info offset"))?;
        let d = b.get(start..start + len).filter(|d| d.len() >= 32).ok_or(Error::Malformed("fs full size"))?;
        Ok(FsSize {
            total_units: get_u64(d, 0).unwrap(),
            caller_available_units: get_u64(d, 8).unwrap(),
            actual_available_units: get_u64(d, 16).unwrap(),
            sectors_per_unit: get_u32(d, 24).unwrap(),
            bytes_per_sector: get_u32(d, 28).unwrap(),
        })
    }

    // --- ECHO / LOGOFF / TREE_DISCONNECT ---

    pub fn echo_request(&mut self) -> Result<Vec<u8>> {
        let h = self.start(cmd::ECHO, 1, Pending::Echo)?;
        Ok(Self::message(h, &[4, 0, 0, 0]))
    }

    pub fn on_echo(&mut self, reply: &[u8]) -> Result<()> {
        self.take(reply, Pending::Echo, &[]).map(|_| ())
    }

    pub fn tree_disconnect_request(&mut self) -> Result<Vec<u8>> {
        let h = self.start(cmd::TREE_DISCONNECT, 1, Pending::TreeDisconnect)?;
        Ok(Self::message(h, &[4, 0, 0, 0]))
    }

    pub fn on_tree_disconnect(&mut self, reply: &[u8]) -> Result<()> {
        self.take(reply, Pending::TreeDisconnect, &[]).map(|_| ())?;
        self.tree_id = 0;
        Ok(())
    }

    pub fn logoff_request(&mut self) -> Result<Vec<u8>> {
        let h = self.start(cmd::LOGOFF, 1, Pending::Logoff)?;
        Ok(Self::message(h, &[4, 0, 0, 0]))
    }

    pub fn on_logoff(&mut self, reply: &[u8]) -> Result<()> {
        self.take(reply, Pending::Logoff, &[]).map(|_| ())?;
        self.session_id = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn reply(h: Header, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Header { flags: h.flags | FLAG_SERVER_TO_REDIR, ..h }.encode(&mut out);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn header_round_trip() {
        let h = Header { credit_charge: 1, status: 0, command: cmd::READ, credits: 64, flags: 0, next_command: 0, message_id: 7, tree_id: 3, session_id: 0x1122, async_id: 0 };
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(out.len(), HEADER_SIZE);
        assert_eq!(&out[..4], &PROTOCOL_ID);
        assert_eq!(Header::decode(&out).unwrap(), h);
    }

    #[test]
    fn transport_frame() {
        let f = frame(&[1, 2, 3]);
        assert_eq!(f, [0, 0, 0, 3, 1, 2, 3]);
        assert_eq!(frame_len(&f), Some(3));
        assert_eq!(frame_len(&[0, 1, 0, 0]), Some(65536));
    }

    #[test]
    fn negotiate_layout() {
        let mut s = Session::new([9u8; 16]);
        let req = s.negotiate_request().unwrap();
        let body = &req[4 + HEADER_SIZE..];
        assert_eq!(get_u16(body, 0), Some(36));
        assert_eq!(get_u16(body, 2), Some(4));
        assert_eq!(&body[12..28], &[9u8; 16]);
        assert_eq!(body.len(), 36 + 8);
        assert_eq!(get_u16(body, 36), Some(dialect::SMB2_0_2));
        // A 3.0.2 reply.
        let mut b = Vec::new();
        put_u16(&mut b, 65);
        put_u16(&mut b, 1);
        put_u16(&mut b, dialect::SMB3_0_2);
        put_u16(&mut b, 0);
        b.extend_from_slice(&[7u8; 16]);
        put_u32(&mut b, 0x2f);
        put_u32(&mut b, 8 << 20);
        put_u32(&mut b, 8 << 20);
        put_u32(&mut b, 8 << 20);
        put_u64(&mut b, 0);
        put_u64(&mut b, 0);
        put_u16(&mut b, 0);
        put_u16(&mut b, 0);
        put_u32(&mut b, 0);
        let r = reply(Header { command: cmd::NEGOTIATE, credits: 10, ..Default::default() }, &b);
        let n = s.on_negotiate(&r).unwrap();
        assert_eq!(n.dialect, dialect::SMB3_0_2);
        assert_eq!(n.max_read, 8 << 20);
        assert_eq!(s.credits(), 10);
    }

    #[test]
    fn session_setup_and_tree() {
        let mut s = Session::new([0u8; 16]);
        s.negotiated.dialect = dialect::SMB2_1;
        let req = s.session_setup_request().unwrap();
        let body = &req[4 + HEADER_SIZE..];
        assert_eq!(get_u16(body, 0), Some(25));
        assert_eq!(get_u16(body, 12), Some(88));
        assert_eq!(&body[24..32], b"NTLMSSP\0");
        // The challenge.
        let mut token = Vec::new();
        token.extend_from_slice(b"NTLMSSP\0");
        put_u32(&mut token, 2);
        token.extend_from_slice(&[0u8; 36]);
        token.extend_from_slice(&[0u8; 8]); // version
        let mut b = Vec::new();
        put_u16(&mut b, 9);
        put_u16(&mut b, 0);
        put_u16(&mut b, 72);
        put_u16(&mut b, token.len() as u16);
        b.extend_from_slice(&token);
        let r = reply(Header { command: cmd::SESSION_SETUP, status: status::MORE_PROCESSING_REQUIRED, session_id: 0x55, credits: 1, ..Default::default() }, &b);
        let auth = s.session_setup_finish(&r, &Credentials { workstation: String::from("prism"), ..Default::default() }, [7; 8], 0).unwrap();
        assert_eq!(s.session_id, 0x55);
        let h = Header::decode(&auth[4..]).unwrap();
        assert_eq!(h.session_id, 0x55);
        assert_eq!(h.message_id, 1);
        let ab = &auth[4 + HEADER_SIZE + 24..];
        assert_eq!(get_u32(ab, 8), Some(3));
        assert_eq!(get_u16(ab, 12), Some(1)); // LM response: one byte
        assert_eq!(get_u16(ab, 44), Some(10)); // workstation "prism" in UTF-16
        let mut b = Vec::new();
        put_u16(&mut b, 9);
        put_u16(&mut b, 1);
        put_u16(&mut b, 72);
        put_u16(&mut b, 0);
        let r = reply(Header { command: cmd::SESSION_SETUP, session_id: 0x55, message_id: 1, credits: 1, ..Default::default() }, &b);
        s.on_session_setup(&r).unwrap();
        assert_eq!(s.session_flags, 1);
        let req = s.tree_connect_request("10.20.25.5", "skydrive").unwrap();
        let body = &req[4 + HEADER_SIZE..];
        assert_eq!(get_u16(body, 0), Some(9));
        assert_eq!(from_utf16(&body[8..]), "\\\\10.20.25.5\\skydrive");
        let mut b = Vec::new();
        put_u16(&mut b, 16);
        b.push(1);
        b.push(0);
        put_u32(&mut b, 0);
        put_u32(&mut b, 0);
        put_u32(&mut b, 0x1f01ff);
        let r = reply(Header { command: cmd::TREE_CONNECT, session_id: 0x55, tree_id: 5, message_id: 2, credits: 1, ..Default::default() }, &b);
        assert_eq!(s.on_tree_connect(&r).unwrap(), (1, 0x1f01ff));
        assert_eq!(s.tree_id, 5);
    }

    #[test]
    fn create_read_and_listing() {
        let mut s = Session::new([0u8; 16]);
        s.negotiated.dialect = dialect::SMB3_0_2;
        s.negotiated.max_read = 1 << 20;
        s.session_id = 1;
        s.tree_id = 1;
        s.credits = 32;
        let req = s.create_request("nvr/recordings", access::LIST, 0, access::SHARE_ALL, access::OPEN, access::OPT_DIRECTORY_FILE).unwrap();
        let body = &req[4 + HEADER_SIZE..];
        assert_eq!(get_u16(body, 0), Some(57));
        assert_eq!(get_u16(body, 44), Some(120));
        assert_eq!(from_utf16(&body[56..]), "nvr\\recordings");
        let mut b = Vec::new();
        put_u16(&mut b, 89);
        b.extend_from_slice(&[0u8; 86]);
        b[56] = access::ATTR_DIRECTORY as u8;
        b[64] = 0xAA;
        b[72] = 0xBB;
        let r = reply(Header { command: cmd::CREATE, message_id: 0, credits: 1, ..Default::default() }, &b);
        let o = s.on_create(&r).unwrap();
        assert!(o.is_directory());
        assert_eq!(o.id, FileId { persistent: 0xAA, volatile: 0xBB });
        // A 1 MiB read charges 16 credits and advances the message id by 16.
        let req = s.read_request(o.id, 4096, 1 << 20).unwrap();
        let h = Header::decode(&req[4..]).unwrap();
        assert_eq!(h.credit_charge, 16);
        assert_eq!(h.message_id, 1);
        let mut b = Vec::new();
        put_u16(&mut b, 17);
        b.push(80);
        b.push(0);
        put_u32(&mut b, 3);
        put_u32(&mut b, 0);
        put_u32(&mut b, 0);
        b.extend_from_slice(b"abc");
        // The server answers it in two messages: an interim STATUS_PENDING that carries
        // the credits, then the data with none. The credits are kept.
        let before = s.credits();
        let interim = reply(Header { command: cmd::READ, message_id: 1, credits: 16, status: status::PENDING, flags: FLAG_ASYNC, ..Default::default() }, &[9, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(s.on_read(&interim).unwrap_err(), Error::Status(status::PENDING));
        let r = reply(Header { command: cmd::READ, message_id: 1, credits: 0, flags: FLAG_ASYNC, ..Default::default() }, &b);
        assert_eq!(s.on_read(&r).unwrap(), b"abc");
        assert_eq!(s.credits(), before + 16);
        assert_eq!(s.next_message_id, 17);
        // A listing with two entries.
        let req = s.query_directory_request(o.id, true).unwrap();
        assert_eq!(Header::decode(&req[4..]).unwrap().message_id, 17);
        let mut entries = Vec::new();
        for (i, (name, attrs)) in [("clips", access::ATTR_DIRECTORY), ("a.mp4", access::ATTR_NORMAL)].iter().enumerate() {
            let n = utf16(name);
            let mut e = Vec::new();
            put_u32(&mut e, if i == 0 { 64 + n.len() as u32 } else { 0 });
            put_u32(&mut e, 0);
            for _ in 0..4 {
                put_u64(&mut e, unix_to_filetime(1_700_000_000, 0));
            }
            put_u64(&mut e, 1234);
            put_u64(&mut e, 4096);
            put_u32(&mut e, *attrs);
            put_u32(&mut e, n.len() as u32);
            e.extend_from_slice(&n);
            entries.extend_from_slice(&e);
        }
        let mut b = Vec::new();
        put_u16(&mut b, 9);
        put_u16(&mut b, 72);
        put_u32(&mut b, entries.len() as u32);
        b.extend_from_slice(&entries);
        let r = reply(Header { command: cmd::QUERY_DIRECTORY, message_id: 17, credits: 1, ..Default::default() }, &b);
        let list = s.on_query_directory(&r).unwrap().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "clips");
        assert!(list[0].is_directory());
        assert_eq!(list[1].name, "a.mp4");
        assert_eq!(list[1].end_of_file, 1234);
        assert_eq!(filetime_to_unix(list[1].last_write_time), (1_700_000_000, 0));
        let req = s.query_directory_request(o.id, false).unwrap();
        let r = reply(Header { command: cmd::QUERY_DIRECTORY, status: status::NO_MORE_FILES, message_id: Header::decode(&req[4..]).unwrap().message_id, credits: 1, ..Default::default() }, &[9, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(s.on_query_directory(&r).unwrap().is_none());
    }

    #[test]
    fn create_close_compound() {
        let mut s = Session::new([0u8; 16]);
        s.negotiated.dialect = dialect::SMB3_0_2;
        s.session_id = 1;
        s.tree_id = 1;
        s.credits = 8;
        let req = s.create_close_request("a/b.txt", access::FILE_READ_ATTRIBUTES, 0, access::SHARE_ALL, access::OPEN, 0).unwrap();
        let msg = &req[4..];
        let first = Header::decode(msg).unwrap();
        assert_eq!((first.command, first.message_id), (cmd::CREATE, 0));
        let next = first.next_command as usize;
        assert!(next > 0 && next % 8 == 0);
        let second = Header::decode(&msg[next..]).unwrap();
        assert_eq!((second.command, second.message_id, second.flags), (cmd::CLOSE, 1, FLAG_RELATED));
        assert_eq!(&msg[next + HEADER_SIZE + 8..next + HEADER_SIZE + 24], &[0xff; 16]);
        assert_eq!(s.credits(), 6);
        let mut create = Vec::new();
        put_u16(&mut create, 89);
        create.extend_from_slice(&[0u8; 87]);
        create[48] = 42; // end of file
        let close = [60u8, 0, 0, 0, 0, 0, 0, 0];
        // Both replies in one message.
        let mut both = reply(Header { command: cmd::CREATE, message_id: 0, credits: 1, ..Default::default() }, &create);
        while both.len() % 8 != 0 {
            both.push(0);
        }
        let n = both.len() as u32;
        both[20..24].copy_from_slice(&n.to_le_bytes());
        both.extend(reply(Header { command: cmd::CLOSE, message_id: 1, credits: 1, ..Default::default() }, &close));
        assert_eq!(s.on_create_close(&both).unwrap().end_of_file, 42);
        assert!(!s.outstanding());
        assert_eq!(s.credits(), 8);
        // The same as two messages, the CREATE failing.
        s.create_close_request("missing", access::FILE_READ_ATTRIBUTES, 0, access::SHARE_ALL, access::OPEN, 0).unwrap();
        let r = reply(Header { command: cmd::CREATE, message_id: 2, status: status::OBJECT_NAME_NOT_FOUND, credits: 1, ..Default::default() }, &[9, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(s.on_create_close(&r).unwrap_err(), Error::Status(status::PENDING));
        let r = reply(Header { command: cmd::CLOSE, message_id: 3, status: status::OBJECT_NAME_NOT_FOUND, credits: 1, ..Default::default() }, &[9, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(s.on_create_close(&r).unwrap_err(), Error::Status(status::OBJECT_NAME_NOT_FOUND));
        assert!(!s.outstanding());
    }

    #[test]
    fn mismatched_reply_is_rejected() {
        let mut s = Session::new([0u8; 16]);
        s.session_id = 1;
        s.tree_id = 1;
        let _ = s.close_request(FileId::default()).unwrap();
        let r = reply(Header { command: cmd::READ, message_id: 0, ..Default::default() }, &[60, 0]);
        assert_eq!(s.on_close(&r), Err(Error::Mismatch));
        let r = reply(Header { command: cmd::CLOSE, message_id: 0, status: status::ACCESS_DENIED, ..Default::default() }, &[9, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(s.on_close(&r), Err(Error::Status(status::ACCESS_DENIED)));
        assert!(!s.outstanding());
    }

    #[test]
    fn fs_full_size_round_trip() {
        let mut s = Session::new([0u8; 16]);
        s.session_id = 1;
        s.tree_id = 1;
        let id = FileId { persistent: 5, volatile: 6 };
        let req = s.fs_full_size_request(id).unwrap();
        let body = &req[4 + HEADER_SIZE..];
        assert_eq!(Header::decode(&req[4..]).unwrap().command, cmd::QUERY_INFO);
        assert_eq!(body.len(), 41);
        assert_eq!((get_u16(body, 0), body[2], body[3], get_u32(body, 4)), (Some(41), 2, 7, Some(32)));
        assert_eq!(get_u64(body, 24), Some(5));
        assert_eq!(get_u64(body, 32), Some(6));
        let mut info = Vec::new();
        for v in [1000u64, 400, 450] {
            info.extend_from_slice(&v.to_le_bytes());
        }
        info.extend_from_slice(&8u32.to_le_bytes());
        info.extend_from_slice(&512u32.to_le_bytes());
        let mut b = Vec::new();
        put_u16(&mut b, 9);
        put_u16(&mut b, (HEADER_SIZE + 8) as u16);
        put_u32(&mut b, info.len() as u32);
        b.extend_from_slice(&info);
        let r = reply(Header { command: cmd::QUERY_INFO, message_id: 0, credits: 1, ..Default::default() }, &b);
        let fs = s.on_fs_full_size(&r).unwrap();
        assert_eq!((fs.total_bytes(), fs.available_bytes(), fs.free_bytes()), (1000 * 4096, 400 * 4096, 450 * 4096));
        assert!(!s.outstanding());
    }
}
