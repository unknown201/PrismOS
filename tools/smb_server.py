"""A small SMB2 file server for tests and benchmarks of the share client (sharefsd).

Serves one host directory as one share over SMB 3.0.2 (and 2.0.2/2.1), unsigned and
unencrypted, with exactly the commands `crates/prism-smb` sends: NEGOTIATE, SESSION_SETUP
(raw NTLMSSP), TREE_CONNECT, CREATE, CLOSE, READ, WRITE, FLUSH, QUERY_DIRECTORY,
SET_INFO (end of file, delete on close, rename), QUERY_INFO (volume size only), ECHO,
LOGOFF, TREE_DISCONNECT.

Without --user every session is a guest. With --user/--password the NTLMv2 response is
checked, and an anonymous session is refused at TREE_CONNECT the way Samba refuses one
for a share with `valid users` (so the client's credential path is tested too).

    python tools/smb_server.py ROOT [--port 14450] [--share bench] [--user U --password P]

QEMU's user network reaches it from the guest as 10.0.2.2:<port>
(`share://10.0.2.2:14450/bench`). Test fixture only: no locking, no oplocks, one request
at a time per connection, paths confined to ROOT.
"""
import argparse
import hashlib
import hmac
import os
import socket
import stat
import shutil
import struct
import threading
import time

# --- constants ([MS-SMB2]) ------------------------------------------------------------------

NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, FLUSH, READ, WRITE = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9
ECHO, QUERY_DIRECTORY, QUERY_INFO, SET_INFO = 13, 14, 16, 17

SUCCESS = 0
MORE_PROCESSING_REQUIRED = 0xC0000016
NO_MORE_FILES = 0x80000006
END_OF_FILE = 0xC0000011
INVALID_PARAMETER = 0xC000000D
OBJECT_NAME_NOT_FOUND = 0xC0000034
OBJECT_PATH_NOT_FOUND = 0xC000003A
OBJECT_NAME_COLLISION = 0xC0000035
ACCESS_DENIED = 0xC0000022
LOGON_FAILURE = 0xC000006D
BAD_NETWORK_NAME = 0xC00000CC
NOT_A_DIRECTORY = 0xC0000103
FILE_IS_A_DIRECTORY = 0xC00000BA
DIRECTORY_NOT_EMPTY = 0xC0000101
NOT_SUPPORTED = 0xC00000BB
FILE_CLOSED = 0xC0000128
USER_SESSION_DELETED = 0xC0000203

FLAG_SERVER_TO_REDIR = 1
ATTR_DIRECTORY, ATTR_NORMAL = 0x10, 0x80
OPT_DIRECTORY_FILE, OPT_NON_DIRECTORY_FILE, OPT_DELETE_ON_CLOSE = 0x1, 0x40, 0x1000
SUPERSEDE, OPEN, CREATE_NEW, OPEN_IF, OVERWRITE, OVERWRITE_IF = range(6)
FILE_READ_DATA, FILE_WRITE_DATA, FILE_APPEND_DATA = 1, 2, 4
MAX_IO = 8 << 20
CREDITS_MAX = 128
EPOCH_DIFF = 116444736000000000


def filetime(t):
    return int(t * 10_000_000) + EPOCH_DIFF


def utf16(s):
    return s.encode('utf-16-le')


# --- NTLMv2 check (MD4 is often missing from hashlib, so it is here) -----------------------

def md4(data):
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rotl(v, s): return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
    n = len(data)
    data = data + b'\x80' + b'\0' * ((55 - n) % 64) + struct.pack('<Q', n * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for i in range(0, len(data), 64):
        x = struct.unpack('<16I', data[i:i + 64])
        aa, bb, cc, dd = a, b, c, d
        for k, s in zip(range(16), (3, 7, 11, 19) * 4):
            a, b, c, d = d, rotl((a + f(b, c, d) + x[k]) & 0xFFFFFFFF, s), b, c
        for k, s in zip((0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13) * 4):
            a, b, c, d = d, rotl((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s), b, c
        for k, s in zip((0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15) * 4):
            a, b, c, d = d, rotl((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s), b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack('<4I', a, b, c, d)


def ntlm_field(token, at):
    length, _, offset = struct.unpack_from('<HHI', token, at)
    return token[offset:offset + length]


def ntlmv2_ok(token, challenge, user, password):
    """An AUTHENTICATE message from `user` with `password` (any domain the client named)."""
    if token[:8] != b'NTLMSSP\0' or struct.unpack_from('<I', token, 8)[0] != 3:
        return False
    nt = ntlm_field(token, 20)
    domain = ntlm_field(token, 28).decode('utf-16-le', 'replace')
    name = ntlm_field(token, 36).decode('utf-16-le', 'replace')
    if name.lower() != user.lower() or len(nt) < 24:
        return False
    owf = hmac.new(md4(utf16(password)), utf16(name.upper() + domain), 'md5').digest()
    return hmac.compare_digest(hmac.new(owf, challenge + nt[16:], 'md5').digest(), nt[:16])


def ntlm_user(token):
    try:
        return ntlm_field(token, 36).decode('utf-16-le', 'replace')
    except struct.error:
        return ''


def challenge_message(server_challenge):
    target = utf16('PRISMTEST')
    info = struct.pack('<HH', 2, len(target)) + target + struct.pack('<HH', 1, len(target)) + target + struct.pack('<HH', 0, 0)
    flags = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00800000 | 0x20000000 | 0x80000000 | 0x00020000
    head = b'NTLMSSP\0' + struct.pack('<I', 2)
    head += struct.pack('<HHI', len(target), len(target), 56)  # target name
    head += struct.pack('<I', flags) + server_challenge + b'\0' * 8
    head += struct.pack('<HHI', len(info), len(info), 56 + len(target))
    head += b'\x06\x01\xb1\x1d\0\0\0\x0f'  # version
    return head + target + info


# --- the share ----------------------------------------------------------------------------

class Handle:
    def __init__(self, path, is_dir, fd, delete_on_close):
        self.path, self.is_dir, self.fd, self.delete_on_close = path, is_dir, fd, delete_on_close
        self.listing = None
        self.cursor = 0


class Connection:
    def __init__(self, server, sock):
        self.server, self.sock = server, sock
        self.handles = {}
        self.next_handle = 1
        self.session_id = 0
        self.authed = False
        self.user = ''
        self.challenge = b''
        self.balance = 1  # credits the client holds
        self.dialect = 0

    # --- framing ---

    def recv_exact(self, n):
        chunks, got = [], 0
        while got < n:
            b = self.sock.recv(min(n - got, 1 << 20))
            if not b:
                raise ConnectionError('closed')
            chunks.append(b)
            got += len(b)
        return b''.join(chunks)

    def run(self):
        try:
            while True:
                head = self.recv_exact(4)
                if head[0] != 0:
                    return
                n = (head[1] << 16) | (head[2] << 8) | head[3]
                msg = self.recv_exact(n)
                if msg[:4] == b'\xffSMB':
                    return  # SMB1: not spoken here
                # A stalled server (Server.pause, outage tests): requests go unanswered.
                while self.server.paused.is_set():
                    time.sleep(0.05)
                self.compound(msg)
        except (ConnectionError, OSError):
            pass
        finally:
            for h in self.handles.values():
                self.release(h)
            self.sock.close()

    def reply(self, req, status, body, tree_id=None, session_id=None):
        (_, _, charge, _, command, wanted, flags, _, message_id, _, req_tree, req_session) = struct.unpack_from('<4sHHIHHIIQIIQ', req)
        # Keep the client at CREDITS_MAX: it spent max(1, charge) on this request.
        self.balance = max(0, self.balance - max(1, charge))
        grant = max(1 if self.balance == 0 else 0, CREDITS_MAX - self.balance)
        self.balance += grant
        header = struct.pack('<4sHHIHHIIQIIQ16s', b'\xfeSMB', 64, charge, status, command, grant, FLAG_SERVER_TO_REDIR, 0, message_id, 0,
                             req_tree if tree_id is None else tree_id, req_session if session_id is None else session_id, b'\0' * 16)
        if isinstance(body, (list, tuple)):
            parts = [header, *body]
        else:
            parts = [header, body]
        self.out.append(b''.join(parts))
        self.last_status = status

    def error(self, req, status):
        self.reply(req, status, struct.pack('<HBBI', 9, 0, 0, 0) + b'\0')

    # --- commands ---

    FILE_ID_AT = {CLOSE: 8, FLUSH: 8, READ: 16, WRITE: 16, QUERY_DIRECTORY: 8, SET_INFO: 16, QUERY_INFO: 24}

    def compound(self, msg):
        """One transport message: a request or a compound of them. Related requests act on
        the file the compound's CREATE opened (file id all ones) and fail as it failed; the
        replies go back compounded the same way, in one message."""
        self.out = []
        at, related_handle, related_status = 0, None, SUCCESS
        while True:
            next_command = struct.unpack_from('<I', msg, at + 20)[0]
            req = msg[at:at + next_command] if next_command else msg[at:]
            command, flags = struct.unpack_from('<HxxI', req, 12)
            if flags & 0x4 and related_status != SUCCESS:
                self.error(req, related_status)
            else:
                file_at = self.FILE_ID_AT.get(command)
                if flags & 0x4 and file_at is not None and related_handle and req[64 + file_at:64 + file_at + 16] == b'\xff' * 16:
                    req = req[:64 + file_at] + struct.pack('<QQ', related_handle, related_handle) + req[64 + file_at + 16:]
                self.dispatch(req)
                if command == CREATE:
                    related_status = self.last_status
                    related_handle = self.next_handle - 1 if self.last_status == SUCCESS else None
            if not next_command:
                break
            at += next_command
        for i in range(len(self.out) - 1):
            self.out[i] += b'\0' * (-len(self.out[i]) % 8)
            self.out[i] = self.out[i][:20] + struct.pack('<I', len(self.out[i])) + self.out[i][24:]
        data = b''.join(self.out)
        self.sock.sendall(struct.pack('>I', len(data)) + data)

    def dispatch(self, req):
        command = struct.unpack_from('<H', req, 12)[0]
        body = req[64:]
        session = struct.unpack_from('<Q', req, 40)[0]
        if command not in (NEGOTIATE, SESSION_SETUP, ECHO) and (not self.authed or session != self.session_id):
            return self.error(req, USER_SESSION_DELETED)
        handler = {
            NEGOTIATE: self.negotiate, SESSION_SETUP: self.session_setup, LOGOFF: self.logoff,
            TREE_CONNECT: self.tree_connect, TREE_DISCONNECT: self.simple, CREATE: self.create,
            CLOSE: self.close, FLUSH: self.flush, READ: self.read, WRITE: self.write, ECHO: self.simple,
            QUERY_DIRECTORY: self.query_directory, SET_INFO: self.set_info, QUERY_INFO: self.query_info,
        }.get(command)
        if handler is None:
            return self.error(req, NOT_SUPPORTED)
        # As Samba: from 2.1 on, a request moving more than 64 KiB is charged a credit per
        # 64 KiB, and an undercharged one is refused.
        size = {READ: lambda: struct.unpack_from('<I', body, 4)[0], WRITE: lambda: struct.unpack_from('<I', body, 4)[0],
                QUERY_DIRECTORY: lambda: struct.unpack_from('<I', body, 28)[0]}.get(command)
        charge = struct.unpack_from('<H', req, 6)[0]
        if size and self.dialect >= 0x0210 and max(1, charge) < (size() + 65535) // 65536:
            return self.error(req, INVALID_PARAMETER)
        try:
            handler(req, body)
        except OSError as exc:
            self.error(req, ACCESS_DENIED if isinstance(exc, PermissionError) else INVALID_PARAMETER)

    def negotiate(self, req, body):
        count = struct.unpack_from('<H', body, 2)[0]
        dialects = struct.unpack_from('<%dH' % count, body, 36)
        dialect = max(d for d in dialects if d in (0x0202, 0x0210, 0x0300, 0x0302))
        self.dialect = dialect
        now = filetime(time.time())
        out = struct.pack('<HHHH16sIIIIQQHHI', 65, 1, dialect, 0, self.server.guid, 0x4 if dialect >= 0x0210 else 0,
                          MAX_IO, MAX_IO, MAX_IO, now, 0, 128, 0, 0) + b'\0'
        self.reply(req, SUCCESS, out)

    def session_setup(self, req, body):
        off, length = struct.unpack_from('<HH', body, 12)
        token = req[off:off + length]
        kind = struct.unpack_from('<I', token, 8)[0] if token[:8] == b'NTLMSSP\0' else 0
        if kind == 1:
            self.session_id = int.from_bytes(os.urandom(6), 'little') | 1
            self.challenge = os.urandom(8)
            blob = challenge_message(self.challenge)
            return self.reply(req, MORE_PROCESSING_REQUIRED, struct.pack('<HHHH', 9, 0, 72, len(blob)) + blob, session_id=self.session_id)
        if kind != 3:
            return self.error(req, LOGON_FAILURE)
        user = ntlm_user(token)
        if self.server.user and user:
            if not ntlmv2_ok(token, self.challenge, self.server.user, self.server.password):
                return self.error(req, LOGON_FAILURE)
            flags = 0
        else:
            flags = 1  # guest (anonymous or unknown user), as `map to guest = bad user`
        self.authed, self.user = True, user if flags == 0 else ''
        self.reply(req, SUCCESS, struct.pack('<HHHH', 9, flags, 72, 0), session_id=self.session_id)

    def logoff(self, req, body):
        self.authed = False
        self.reply(req, SUCCESS, struct.pack('<HH', 4, 0))

    def simple(self, req, body):
        self.reply(req, SUCCESS, struct.pack('<HH', 4, 0))

    def tree_connect(self, req, body):
        off, length = struct.unpack_from('<HH', body, 4)
        path = req[off:off + length].decode('utf-16-le')
        if path.rsplit('\\', 1)[-1].lower() != self.server.share.lower():
            return self.error(req, BAD_NETWORK_NAME)
        if self.server.user and not self.user:
            return self.error(req, ACCESS_DENIED)  # `valid users` without the guest
        self.reply(req, SUCCESS, struct.pack('<HBBIII', 16, 1, 0, 0, 0, 0x1F01FF), tree_id=1)

    def local(self, wire):
        parts = [p for p in wire.replace('\\', '/').split('/') if p not in ('', '.')]
        if any(p == '..' for p in parts):
            raise PermissionError
        return os.path.join(self.server.root, *parts) if parts else self.server.root

    def attrs(self, st):
        return ATTR_DIRECTORY if stat.S_ISDIR(st.st_mode) else ATTR_NORMAL

    def info(self, st):
        """Creation, access, write, change, allocation, end of file, attributes."""
        size = 0 if stat.S_ISDIR(st.st_mode) else st.st_size
        return (filetime(st.st_ctime), filetime(st.st_atime), filetime(st.st_mtime), filetime(st.st_mtime), (size + 4095) & ~4095, size, self.attrs(st))

    def create(self, req, body):
        (_, _, _, _, _, _, desired, attributes, _, disposition, options, name_off, name_len) = struct.unpack_from('<HBBIQQIIIIIHH', body)
        name = req[name_off:name_off + name_len].decode('utf-16-le') if name_len else ''
        path = self.local(name)
        parent = os.path.dirname(path)
        if path != self.server.root and not os.path.isdir(parent):
            return self.error(req, OBJECT_PATH_NOT_FOUND)
        exists = os.path.exists(path)
        want_dir = bool(options & OPT_DIRECTORY_FILE)
        action = 1  # opened
        if exists:
            is_dir = os.path.isdir(path)
            if disposition == CREATE_NEW:
                return self.error(req, OBJECT_NAME_COLLISION)
            if want_dir and not is_dir:
                return self.error(req, NOT_A_DIRECTORY)
            if is_dir and options & OPT_NON_DIRECTORY_FILE:
                return self.error(req, FILE_IS_A_DIRECTORY)
            if is_dir and options & OPT_DELETE_ON_CLOSE and os.listdir(path):
                return self.error(req, DIRECTORY_NOT_EMPTY)
            if not is_dir and disposition in (SUPERSEDE, OVERWRITE, OVERWRITE_IF):
                with open(path, 'r+b') as f:
                    f.truncate(0)
                action = 3  # overwritten
        else:
            if disposition in (OPEN, OVERWRITE):
                return self.error(req, OBJECT_NAME_NOT_FOUND)
            if want_dir:
                os.mkdir(path)
            else:
                open(path, 'xb').close()
            is_dir = want_dir
            action = 2  # created
        fd = None
        if not is_dir and desired & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA):
            fd = os.open(path, (os.O_RDWR if desired & (FILE_WRITE_DATA | FILE_APPEND_DATA) else os.O_RDONLY) | getattr(os, 'O_BINARY', 0))
        handle = self.next_handle
        self.next_handle += 1
        self.handles[handle] = Handle(path, is_dir, fd, bool(options & OPT_DELETE_ON_CLOSE))
        info = self.info(os.stat(path))
        out = struct.pack('<HBBIQQQQQQIIQQII', 89, 0, 0, action, *info, 0, handle, handle, 0, 0) + b'\0'
        self.reply(req, SUCCESS, out)

    def handle_of(self, body, at):
        persistent, volatile = struct.unpack_from('<QQ', body, at)
        return self.handles.get(volatile)

    def release(self, h):
        if h.fd is not None:
            os.close(h.fd)
            h.fd = None
        if h.delete_on_close:
            if h.is_dir:
                os.rmdir(h.path)
            else:
                os.unlink(h.path)

    def close(self, req, body):
        persistent, volatile = struct.unpack_from('<QQ', body, 8)
        h = self.handles.pop(volatile, None)
        if h is None:
            return self.error(req, FILE_CLOSED)
        try:
            self.release(h)
        except OSError:
            return self.error(req, DIRECTORY_NOT_EMPTY if h.is_dir else ACCESS_DENIED)
        self.reply(req, SUCCESS, struct.pack('<HHI', 60, 0, 0) + b'\0' * 52)

    def flush(self, req, body):
        h = self.handle_of(body, 8)
        if h is None:
            return self.error(req, FILE_CLOSED)
        if h.fd is not None and self.server.fsync:
            os.fsync(h.fd)
        self.reply(req, SUCCESS, struct.pack('<HH', 4, 0))

    def read(self, req, body):
        (_, _, _, length, offset) = struct.unpack_from('<HBBIQ', body)
        h = self.handle_of(body, 16)
        if h is None:
            return self.error(req, FILE_CLOSED)
        if h.fd is None:
            return self.error(req, FILE_IS_A_DIRECTORY if h.is_dir else ACCESS_DENIED)
        os.lseek(h.fd, offset, os.SEEK_SET)
        data = os.read(h.fd, min(length, MAX_IO))
        if not data:
            return self.error(req, END_OF_FILE)
        self.reply(req, SUCCESS, [struct.pack('<HBBIII', 17, 80, 0, len(data), 0, 0), data])

    def write(self, req, body):
        (_, data_off, length, offset) = struct.unpack_from('<HHIQ', body)
        h = self.handle_of(body, 16)
        if h is None:
            return self.error(req, FILE_CLOSED)
        if h.fd is None:
            return self.error(req, ACCESS_DENIED)
        data = memoryview(req)[data_off:data_off + length]
        os.lseek(h.fd, offset, os.SEEK_SET)
        n = os.write(h.fd, data)
        self.reply(req, SUCCESS, struct.pack('<HHIIHH', 17, 0, n, 0, 0, 0))

    def query_directory(self, req, body):
        (_, klass, flags, _) = struct.unpack_from('<HBBI', body)
        h = self.handle_of(body, 8)
        out_len = struct.unpack_from('<I', body, 28)[0]
        if h is None:
            return self.error(req, FILE_CLOSED)
        if not h.is_dir:
            return self.error(req, NOT_A_DIRECTORY)
        if klass != 1:
            return self.error(req, NOT_SUPPORTED)
        if h.listing is None or flags & (0x01 | 0x10):
            h.listing = ['.', '..'] + sorted(os.listdir(h.path))
            h.cursor = 0
        if h.cursor >= len(h.listing):
            return self.error(req, NO_MORE_FILES)
        entries, total, last = [], 0, None
        while h.cursor < len(h.listing):
            name = h.listing[h.cursor]
            try:
                st = os.stat(os.path.join(h.path, name))
            except OSError:
                h.cursor += 1
                continue
            encoded = utf16(name)
            # A directory entry has the end of file before the allocation size (the CREATE
            # response has them the other way round): listed sizes were rounded up to 4 KiB.
            i = self.info(st)
            entry = bytearray(struct.pack('<IIQQQQQQII', 0, 0, *i[:4], i[5], i[4], i[6], len(encoded)) + encoded)
            entry += b'\0' * (-len(entry) % 8)
            if total + len(entry) > out_len and entries:
                break
            if last is not None:
                struct.pack_into('<I', entries[last], 0, len(entries[last]))
            entries.append(entry)
            last = len(entries) - 1
            total += len(entry)
            h.cursor += 1
        data = b''.join(entries)
        self.reply(req, SUCCESS, struct.pack('<HHI', 9, 72, len(data)) + data)

    def query_info(self, req, body):
        """Only the volume's size (SMB2_0_INFO_FILESYSTEM, FileFsFullSizeInformation), from
        the disk the root lives on, in 4 KiB allocation units."""
        (_, info_type, klass, out_len) = struct.unpack_from('<HBBI', body)
        if self.handle_of(body, 24) is None:
            return self.error(req, FILE_CLOSED)
        if (info_type, klass) != (2, 7):
            return self.error(req, NOT_SUPPORTED)
        if out_len < 32:
            return self.error(req, INVALID_PARAMETER)
        du = shutil.disk_usage(self.server.root)
        info = struct.pack('<QQQII', du.total // 4096, du.free // 4096, du.free // 4096, 8, 512)
        self.reply(req, SUCCESS, struct.pack('<HHI', 9, 64 + 8, len(info)) + info)

    def set_info(self, req, body):
        (_, info_type, klass, length, off) = struct.unpack_from('<HBBIH', body)
        h = self.handle_of(body, 16)
        if h is None:
            return self.error(req, FILE_CLOSED)
        payload = req[off:off + length]
        if info_type != 1:
            return self.error(req, NOT_SUPPORTED)
        if klass == 20:  # end of file
            if h.fd is None:
                return self.error(req, ACCESS_DENIED)
            os.ftruncate(h.fd, struct.unpack_from('<Q', payload)[0])
        elif klass == 13:  # disposition
            if payload[0] and h.is_dir and os.listdir(h.path):
                return self.error(req, DIRECTORY_NOT_EMPTY)
            h.delete_on_close = bool(payload[0])
        elif klass == 10:  # rename
            replace = payload[0]
            n = struct.unpack_from('<I', payload, 16)[0]
            target = self.local(payload[20:20 + n].decode('utf-16-le'))
            if os.path.exists(target) and not replace:
                return self.error(req, OBJECT_NAME_COLLISION)
            if h.fd is not None:
                return self.error(req, ACCESS_DENIED)  # Windows hosts cannot rename an open file
            os.replace(h.path, target)
            h.path = target
        else:
            return self.error(req, NOT_SUPPORTED)
        self.reply(req, SUCCESS, struct.pack('<H', 2))


class Server:
    def __init__(self, root, share, user='', password='', fsync=False):
        self.root = os.path.abspath(root)
        self.share, self.user, self.password, self.fsync = share, user, password, fsync
        self.guid = os.urandom(16)
        self.paused = threading.Event()
        self.listener = None
        self.sockets = set()

    def serve(self, host, port, ready=None):
        with socket.create_server((host, port)) as listener:
            self.listener = listener
            if ready:
                ready.set()
            while True:
                try:
                    sock, _ = listener.accept()
                except OSError:
                    return  # stopped
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                self.sockets.add(sock)
                threading.Thread(target=Connection(self, sock).run, daemon=True).start()

    def start(self, host='127.0.0.1', port=14450):
        """Serve from a background thread (the QEMU harness); returns once listening."""
        self.paused.clear()
        ready = threading.Event()
        threading.Thread(target=self.serve, args=(host, port, ready), daemon=True).start()
        ready.wait(10)

    def pause(self):
        """Stall: connections stay open and requests go unanswered (a hung server)."""
        self.paused.set()

    def stop(self):
        """Gone: the listener and every connection close (new connections are refused)."""
        if self.listener:
            self.listener.close()
            self.listener = None
        for sock in list(self.sockets):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self.sockets.clear()
        self.paused.clear()


def serve_baseline(host='127.0.0.1', port=14451):
    """Plain TCP beside the share (for the benchmark's baseline): a request byte and a u32
    count, then `r` sends that many bytes, `w` takes that many and answers one byte, `h`
    takes that many and answers their SHA-256, `e` echoes that many one-byte pings."""
    def one(conn):
        with conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while True:
                head = conn.recv(5, socket.MSG_WAITALL)
                if len(head) < 5:
                    return
                kind, n = head[:1], struct.unpack('<I', head[1:])[0]
                if kind == b'r':
                    block = b'Z' * (1 << 20)
                    while n:
                        k = min(n, len(block))
                        conn.sendall(block[:k])
                        n -= k
                elif kind == b'w':
                    while n:
                        b = conn.recv(min(n, 1 << 20))
                        if not b:
                            return
                        n -= len(b)
                    conn.sendall(b'k')
                elif kind == b'h':
                    digest = hashlib.sha256()
                    while n:
                        b = conn.recv(min(n, 1 << 20))
                        if not b:
                            return
                        digest.update(b)
                        n -= len(b)
                    conn.sendall(digest.digest())
                elif kind == b'e':
                    for _ in range(n):
                        if not conn.recv(1):
                            return
                        conn.sendall(b'e')

    def accept(ready):
        with socket.create_server((host, port)) as listener:
            ready.set()
            while True:
                conn, _ = listener.accept()
                threading.Thread(target=one, args=(conn,), daemon=True).start()

    ready = threading.Event()
    threading.Thread(target=accept, args=(ready,), daemon=True).start()
    ready.wait(10)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('root')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=14450)
    parser.add_argument('--share', default='bench')
    parser.add_argument('--user', default='')
    parser.add_argument('--password', default='')
    parser.add_argument('--fsync', action='store_true', help='FLUSH reaches the disk (fsync)')
    options = parser.parse_args()
    os.makedirs(options.root, exist_ok=True)
    print(f'smb_server: \\\\{options.host}:{options.port}\\{options.share} -> {os.path.abspath(options.root)}', flush=True)
    Server(options.root, options.share, options.user, options.password, options.fsync).serve(options.host, options.port)


if __name__ == '__main__':
    main()
