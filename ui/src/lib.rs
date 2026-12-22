//! The PrismOS web interface (spec Section 5.8), compiled to WebAssembly and served by
//! `webd`. Everything that is state or work lives here: the terminal transcript, the tables
//! with their sorting and filtering, the file browser. The page is a shell: a few hundred
//! bytes of JavaScript hand DOM events and WebSocket messages in and set the HTML this
//! module renders. No framework, no bindings generator: the ABI is four exports and four
//! imports that pass UTF-8 byte ranges.
//!
//! Wire protocol to `webd` (text frames): requests `id\top\targs`, replies
//! `id\tkind\tpayload`; program output arrives in binary frames `[id u32 LE][bytes]`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write;

use prism_abi::media::{self, Kind};
use prism_abi::store::system_tag;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn js_html(id: *const u8, id_len: usize, html: *const u8, html_len: usize);
    fn js_send(text: *const u8, len: usize);
    fn js_scroll(id: *const u8, id_len: usize);
    fn js_log(text: *const u8, len: usize);
    fn js_login(token: *const u8, len: usize);
    fn js_upload(url: *const u8, len: usize);
    fn js_passkey(what: *const u8, len: usize);
}
/// `login`, or `add\t<label>` (see app.js).
fn passkey(what: &str) {
    unsafe { js_passkey(what.as_ptr(), what.len()) }
}
fn login(token: &str) {
    unsafe { js_login(token.as_ptr(), token.len()) }
}
fn upload(url: &str) {
    unsafe { js_upload(url.as_ptr(), url.len()) }
}

fn url_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn set_html(id: &str, html: &str) {
    unsafe { js_html(id.as_ptr(), id.len(), html.as_ptr(), html.len()) }
}
fn send(text: &str) {
    unsafe { js_send(text.as_ptr(), text.len()) }
}
fn scroll(id: &str) {
    unsafe { js_scroll(id.as_ptr(), id.len()) }
}
#[allow(dead_code)]
fn log(text: &str) {
    unsafe { js_log(text.as_ptr(), text.len()) }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

// --- panes -----------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Pane {
    Terminal,
    Processes,
    Nodes,
    Packages,
    Store,
    Files,
    Services,
    Audit,
    Accounts,
    Storage,
}

const PANES: [Pane; 10] = [Pane::Terminal, Pane::Processes, Pane::Nodes, Pane::Packages, Pane::Store, Pane::Files, Pane::Services, Pane::Storage, Pane::Accounts, Pane::Audit];

impl Pane {
    fn key(self) -> &'static str {
        match self {
            Pane::Terminal => "term",
            Pane::Processes => "ps",
            Pane::Nodes => "nodes",
            Pane::Packages => "pkgs",
            Pane::Store => "tags",
            Pane::Files => "files",
            Pane::Services => "services",
            Pane::Audit => "audit",
            Pane::Accounts => "accounts",
            Pane::Storage => "storage",
        }
    }
    fn from_key(k: &str) -> Option<Pane> {
        PANES.iter().copied().find(|p| p.key() == k)
    }
    fn title(self) -> &'static str {
        match self {
            Pane::Terminal => "Terminal",
            Pane::Processes => "Processes",
            Pane::Nodes => "Nodes",
            Pane::Packages => "Packages",
            Pane::Store => "Tags",
            Pane::Files => "Files",
            Pane::Services => "Services",
            Pane::Audit => "Audit",
            Pane::Accounts => "Accounts",
            Pane::Storage => "Storage",
        }
    }
    /// The webd op that fills the pane's table.
    fn op(self) -> &'static str {
        match self {
            Pane::Terminal => "",
            Pane::Processes => "ps",
            Pane::Nodes => "nodes",
            Pane::Packages => "pkgs",
            Pane::Store => "find",
            Pane::Files => "ls",
            Pane::Services => "services",
            Pane::Audit => "audit",
            Pane::Accounts => "users",
            Pane::Storage => "zfs-pools",
        }
    }
    fn columns(self) -> &'static [&'static str] {
        match self {
            Pane::Terminal => &[],
            Pane::Processes => &["Node", "PID", "State", "Threads", "CPU ms", "Program", "User", "Placement"],
            Pane::Nodes => &["Node", "Address", "RTT us", "Uptime ms", "Free MiB", "CPUs", "CPU %", "Run queue", "Features"],
            Pane::Packages => &["Package", "Version", "Kind", "Size", "Installed", "Update"],
            Pane::Store => &["Node", "Size", "Name", "Tags", "Version", "Digest", "Owner"],
            Pane::Files => &["", "Size", "Name", "Tags", "Owner"],
            Pane::Services => &["Service", "State", "Generation"],
            Pane::Audit => &["Time", "Node", "Event", "Who", "Detail"],
            Pane::Accounts => &["ID", "Kind", "Name", "Tags", "Passkeys", "State"],
            Pane::Storage => &["Pool", "GUID", "Host in its labels", "Transaction group", "Last written", "State", "Mounted here"],
        }
    }
    /// Columns compared as numbers when sorting.
    fn numeric(self, col: usize) -> bool {
        match self {
            Pane::Processes => matches!(col, 1 | 3 | 4),
            Pane::Nodes => matches!(col, 2..=7),
            Pane::Packages => col == 3,
            Pane::Store => col <= 1,
            Pane::Files => col == 1,
            Pane::Services => col == 2,
            Pane::Accounts => matches!(col, 0 | 4),
            Pane::Storage => col == 3,
            Pane::Terminal | Pane::Audit => false,
        }
    }
    /// Refreshed on the two-second tick while shown.
    fn live(self) -> bool {
        matches!(self, Pane::Processes | Pane::Nodes | Pane::Services)
    }
    /// The column where webd marks a row as the system's (`prism_abi::store::hidden_file`,
    /// `system_folder`), for the panes that hide those until "Show system files".
    fn system_col(self) -> Option<usize> {
        match self {
            Pane::Files => Some(6),
            Pane::Store => Some(7),
            _ => None,
        }
    }
    /// The column of comma-separated tags whose system tags are hidden with them.
    fn tags_col(self) -> Option<usize> {
        match self {
            Pane::Files => Some(4),
            Pane::Store => Some(3),
            _ => None,
        }
    }
}

/// What the viewer below a file table shows.
enum View {
    /// (path, text) from `cat`.
    Text(String, String),
    /// A stored image, video or audio file, rendered by the browser from its URL.
    Media { title: String, url: String, kind: Kind, file: String },
}

/// The tags of a row as shown: without the system's own unless they are asked for.
fn shown_tags(tags: &str, all: bool) -> String {
    if all {
        return tags.to_string();
    }
    tags.split(',').filter(|t| !t.is_empty() && !system_tag(t)).collect::<Vec<_>>().join(",")
}

/// The preview of a stored media file: an `<img>` for images and SVG (an image never runs
/// its scripts; webd also serves it under a sandboxing policy), a `<video>`/`<audio>` with
/// controls. A format the browser cannot show reveals the download link (app.js).
fn media_html(url: &str, kind: Kind, file: &str) -> String {
    let (url, file) = (esc(url), esc(file));
    let fallback = format!("<div class=\"fallback\" hidden>This browser cannot show {file}. <a class=\"button\" href=\"{url}\" download=\"{file}\">Download</a></div>");
    let el = match kind {
        Kind::Image | Kind::Svg => format!("<img class=\"media\" src=\"{url}\" alt=\"{file}\" data-fallback>"),
        Kind::Video => format!("<video class=\"media\" controls preload=\"metadata\" src=\"{url}\" data-fallback></video>"),
        Kind::Audio => format!("<audio controls preload=\"metadata\" src=\"{url}\" data-fallback></audio>"),
        Kind::Other => String::new(),
    };
    format!("<div class=\"preview\">{el}{fallback}</div>")
}

#[derive(Default)]
struct Table {
    rows: Vec<Vec<String>>,
    sort: Option<(usize, bool)>,
    filter: String,
    loaded: bool,
    error: String,
}

enum Pending {
    Table(Pane),
    Run,
    Cat(String),
    /// An action whose outcome shows in the status line; refresh these panes after.
    Action(&'static str, Vec<Pane>),
    Whoami,
    Usage,
    /// The answer to an admin's word that a pool may be taken over (Storage).
    Takeover,
}

struct App {
    pane: Pane,
    next_id: u64,
    pending: HashMap<u64, Pending>,
    term: String,
    /// The command running in the terminal (its id) and the line that started it.
    running: Option<(u64, String)>,
    tables: HashMap<Pane, Table>,
    path: String,
    /// What the person keeps in this node's store (the Files pane shows it).
    usage: String,
    /// An invite code from the page's link (`#invite=...`), for the login pane.
    invite: String,
    /// The last account change's answer (an invite to pass on), in the Accounts pane.
    notice: String,
    /// The Tags pane's query (empty = every node).
    query: String,
    viewer: Option<View>,
    /// Show the system's files, folders and tags in the Files and Tags panes (hidden by
    /// default; see `prism_abi::store`).
    show_system: bool,
    status: String,
    connected: bool,
    node: String,
    /// Who the interface acts as (the account logged in; empty: the machine).
    user: String,
    /// The name typed into the login pane, until the token's Enter.
    login_name: String,
    /// `locked` shows the login pane; `open` means no token is set on the node.
    auth: String,
    /// Storage: the pool an admin clicked *Take over* for, as its row showed it (name,
    /// GUID, host, transaction group, last written), until Yes or No; and what the
    /// machine answered to the last Yes.
    takeover: Option<[String; 6]>,
    takeover_said: String,
}

const TERM_KEEP: usize = 200 * 1024;

impl App {
    fn new() -> App {
        let mut tables = HashMap::new();
        for p in PANES {
            tables.insert(p, Table::default());
        }
        App {
            pane: Pane::Terminal,
            next_id: 1,
            pending: HashMap::new(),
            term: String::from("PrismOS web console. Type a command; `help` lists them; `@node` at the end runs it elsewhere.\n"),
            running: None,
            tables,
            path: String::from("/"),
            usage: String::new(),
            invite: String::new(),
            notice: String::new(),
            query: String::new(),
            viewer: None,
            show_system: false,
            status: String::from("connecting"),
            connected: false,
            node: String::new(),
            user: String::new(),
            login_name: String::new(),
            auth: String::from("checking"),
            takeover: None,
            takeover_said: String::new(),
        }
    }

    fn request(&mut self, op: &str, args: &str, p: Pending) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.pending.insert(id, p);
        send(&format!("{id}\t{op}\t{args}"));
        id
    }

    fn refresh(&mut self, pane: Pane) {
        if !self.connected || pane == Pane::Terminal {
            return;
        }
        let args = match pane {
            Pane::Files => self.path.clone(),
            Pane::Store => self.query.clone(),
            _ => String::new(),
        };
        self.request(pane.op(), &args, Pending::Table(pane));
        if pane == Pane::Files {
            self.request("usage", "", Pending::Usage);
        }
    }

    fn refresh_all(&mut self) {
        for p in PANES {
            // (Storage reads every disk's labels, and asking is an admin's act that is
            // audited: only when its tab is opened, or by its Refresh.)
            if p != Pane::Storage {
                self.refresh(p);
            }
        }
    }

    // --- events ---

    fn on_open(&mut self) {
        self.connected = true;
        self.status = String::from("connected");
        self.request("whoami", "", Pending::Whoami);
        self.refresh_all();
        self.render_header();
    }

    fn on_close(&mut self) {
        self.connected = false;
        self.status = String::from("disconnected, retrying");
        self.render_header();
    }

    fn on_text(&mut self, text: &str) {
        let mut parts = text.splitn(3, '\t');
        let id: u64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
        let kind = parts.next().unwrap_or("");
        let payload = parts.next().unwrap_or("");
        if kind == "done" {
            if self.running.as_ref().is_some_and(|(r, _)| *r == id) {
                self.running = None;
                self.status = String::from("idle");
                self.render_header();
                self.term_push("prism> ");
            }
            return;
        }
        let Some(p) = self.pending.remove(&id) else { return };
        match (p, kind) {
            (Pending::Table(pane), "rows") => {
                let t = self.tables.get_mut(&pane).unwrap();
                t.rows = payload.lines().map(|l| l.split('\t').map(String::from).collect()).collect();
                t.loaded = true;
                t.error.clear();
                if pane == self.pane {
                    self.render_table();
                }
            }
            (Pending::Table(pane), _) => {
                let t = self.tables.get_mut(&pane).unwrap();
                t.error = payload.to_string();
                if pane == self.pane {
                    self.render_table();
                }
            }
            (Pending::Run, "started") => {
                let mut f = payload.split('\t');
                let (pid, node) = (f.next().unwrap_or("?"), f.next().unwrap_or("?"));
                if let Some((_, line)) = &self.running {
                    let line = line.clone();
                    self.status = format!("{line} running as pid {pid} on {node}");
                    self.render_header();
                }
            }
            (Pending::Run, _) => {
                self.term_push(&format!("{payload}\nprism> "));
                self.running = None;
            }
            (Pending::Cat(path), "ok") => {
                self.viewer = Some(View::Text(path, payload.to_string()));
                self.render_viewer();
            }
            (Pending::Cat(path), _) => {
                self.viewer = Some(View::Text(path, format!("error: {payload}")));
                self.render_viewer();
            }
            (Pending::Action(what, refresh), k) => {
                self.status = if k == "ok" { format!("{what}: {}", if payload.is_empty() { "ok" } else { payload.lines().next().unwrap_or("ok") }) } else { format!("{what} failed: {payload}") };
                self.render_header();
                for p in refresh {
                    self.refresh(p);
                }
            }
            (Pending::Usage, "ok") => {
                self.usage = payload.to_string();
                if self.pane == Pane::Files {
                    self.render_view();
                }
            }
            (Pending::Usage, _) => {}
            (Pending::Takeover, k) => {
                self.takeover_said = if k == "ok" { payload.to_string() } else { format!("Refused: {payload}") };
                self.refresh(Pane::Storage);
                if self.pane == Pane::Storage {
                    self.render_view();
                }
            }
            (Pending::Whoami, _) => {
                let (node, user) = payload.split_once('\t').unwrap_or((payload, ""));
                self.node = node.to_string();
                self.user = user.to_string();
                // A person starts in their home folder (the machine at the root).
                if self.path == "/" && !matches!(user, "" | "system" | "console" | "node" | "machine") {
                    self.path = format!("/home/{user}");
                    self.refresh(Pane::Files);
                }
                self.render_header();
            }
        }
    }

    fn on_binary(&mut self, data: &[u8]) {
        if data.len() < 4 {
            return;
        }
        let text = String::from_utf8_lossy(&data[4..]).into_owned();
        if text.contains("\x1b[2J") {
            self.term.clear();
            let rest = text.rsplit("\x1b[2J").next().unwrap_or("").to_string();
            self.term_push(&rest.replace("\x1b[H", ""));
        } else {
            self.term_push(&text.replace('\r', ""));
        }
    }

    fn term_push(&mut self, s: &str) {
        self.term.push_str(s);
        if self.term.len() > TERM_KEEP {
            let cut = self.term.len() - TERM_KEEP;
            let cut = self.term.char_indices().map(|(i, _)| i).find(|&i| i >= cut).unwrap_or(cut);
            self.term.drain(..cut);
        }
        if self.pane == Pane::Terminal {
            self.render_term();
        }
    }

    fn on_click(&mut self, ev: &str) {
        let mut f = ev.splitn(3, ':');
        let (kind, a, b) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""));
        match kind {
            // Storage: the row's facts are kept as they are shown, and sent as they
            // were shown: the machine takes the pool only if it is still so.
            "takeover" => {
                self.takeover = self.tables[&Pane::Storage].rows.iter().find(|r| r.len() >= 6 && r[1] == a && r[5] == "in-use").map(|r| [r[0].clone(), r[1].clone(), r[2].clone(), r[3].clone(), r[4].clone(), r.get(6).map_or_else(|| String::from("-"), |h| if h == "-" { String::from("not mounted") } else { format!("mounted {h}") })]);
                self.takeover_said.clear();
                self.render_view();
            }
            "takeover-no" => {
                self.takeover = None;
                self.render_view();
            }
            "takeover-yes" => {
                if let Some([_, guid, host, txg, _, _]) = self.takeover.take() {
                    self.takeover_said = String::from("Asked: the machine looks at the pool for a few seconds first…");
                    self.request("zfs-takeover", &format!("{guid} {txg} {host}"), Pending::Takeover);
                }
                self.render_view();
            }
            "tab" => {
                if let Some(p) = Pane::from_key(a) {
                    if p != self.pane {
                        self.viewer = None;
                    }
                    self.pane = p;
                    if !self.tables[&p].loaded {
                        self.refresh(p);
                    }
                    self.render_all();
                }
            }
            "sort" => {
                if let Some(p) = Pane::from_key(a)
                    && let Ok(col) = b.parse::<usize>()
                {
                    let t = self.tables.get_mut(&p).unwrap();
                    t.sort = match t.sort {
                        Some((c, asc)) if c == col => Some((col, !asc)),
                        _ => Some((col, true)),
                    };
                    self.render_table();
                }
            }
            "refresh" => {
                if let Some(p) = Pane::from_key(a) {
                    self.refresh(p);
                }
            }
            "cd" => {
                let target = format!("{a}{}", if b.is_empty() { String::new() } else { format!(":{b}") });
                self.path = normalize(&target);
                self.viewer = None;
                self.refresh(Pane::Files);
                self.render_view();
            }
            "cat" => {
                let path = format!("{a}{}", if b.is_empty() { String::new() } else { format!(":{b}") });
                match media::kind(&path) {
                    Kind::Other => {
                        self.request("cat", &path, Pending::Cat(path.clone()));
                    }
                    kind => {
                        let file = path.rsplit('/').next().unwrap_or(&path).to_string();
                        self.viewer = Some(View::Media { title: path.clone(), url: format!("/file?path={}&inline=1", url_encode(&path)), kind, file });
                        self.render_viewer();
                    }
                }
            }
            // A store object's preview: `view:<id>:<name>`.
            "view" => {
                let file = b.rsplit('/').next().unwrap_or(b).to_string();
                self.viewer = Some(View::Media { title: b.to_string(), url: format!("/object?id={}&inline=1", url_encode(a)), kind: media::kind(b), file });
                self.render_viewer();
            }
            "closeview" => {
                self.viewer = None;
                self.render_viewer();
            }
            "sys" => {
                self.show_system = !self.show_system;
                self.render_view();
            }
            "rm" => {
                let path = format!("{a}{}", if b.is_empty() { String::new() } else { format!(":{b}") });
                let op = if path.ends_with('/') { "rmdir" } else { "rm" };
                let path = path.trim_end_matches('/').to_string();
                self.request(op, &path, Pending::Action("remove", vec![Pane::Files]));
            }
            "kill" => {
                self.request("kill", &format!("{a}\t{b}"), Pending::Action("kill", vec![Pane::Processes]));
            }
            // Sharing is tagging: `public` (anyone reads), `shared` (every account).
            "tagon" | "tagoff" => {
                let op = if kind == "tagon" { "tag" } else { "untag" };
                self.request(op, &format!("{a}\t{b}"), Pending::Action("share", vec![Pane::Files, Pane::Store]));
            }
            "run" => {
                let line = if b.is_empty() { a.to_string() } else { format!("{a} @{b}") };
                self.pane = Pane::Terminal;
                self.render_all();
                self.run_line(&line);
            }
            "clear" => {
                self.term.clear();
                self.term_push("prism> ");
            }
            "upload" => {
                if a == "files" {
                    upload(&format!("/file?path={}", url_encode(&join(&self.path, ""))));
                } else {
                    let tags = if b.is_empty() { "file" } else { b };
                    upload(&format!("/object?tags={}&name=", url_encode(tags)));
                }
            }
            "logout" => login(""),
            "passkey" => {
                self.status = String::from(match a {
                    "login" => "waiting for your passkey",
                    "enroll" => "enrolling your passkey: follow your browser",
                    _ => "adding a passkey: follow your browser",
                });
                self.render_header();
                match a {
                    "login" => passkey("login"),
                    "enroll" => passkey(&format!("enroll\t{}", self.invite.trim())),
                    _ => passkey("add\t"),
                }
            }
            _ => {}
        }
    }

    fn run_line(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        if let Some((id, _)) = &self.running {
            // A program is running: the line is its input.
            let id = *id;
            self.term_push(&format!("{line}\n"));
            send(&format!("0\tstdin\t{id}\t{line}"));
            return;
        }
        self.term_push(&format!("{line}\n"));
        let id = self.request("run", line, Pending::Run);
        self.running = Some((id, line.to_string()));
    }

    fn on_enter(&mut self, name: &str, value: &str) {
        match name {
            "cmd" => self.run_line(value),
            "path" => {
                self.path = normalize(value);
                self.viewer = None;
                self.refresh(Pane::Files);
                self.render_view();
            }
            "invite" => {
                self.invite = value.trim().to_string();
                self.status = String::from("enrolling your passkey: follow your browser");
                self.render_header();
                passkey(&format!("enroll\t{}", self.invite));
            }
            "query" => {
                self.query = value.trim().to_string();
                self.refresh(Pane::Store);
                self.render_view();
            }
            "mkdir" => {
                let p = join(&self.path, value.trim());
                self.request("mkdir", &p, Pending::Action("mkdir", vec![Pane::Files]));
            }
            "newfile" => {
                let p = join(&self.path, value.trim());
                self.request("write", &format!("{p}\t"), Pending::Action("create", vec![Pane::Files]));
            }
            _ => {}
        }
    }

    /// `auth\t<state>` or `upload\t<name>\t<progress>` from the page.
    fn on_host(&mut self, text: &str) {
        let mut f = text.splitn(3, '\t');
        match (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or("")) {
            ("auth", state, why) => {
                let was_locked = self.auth == "locked";
                self.auth = match state {
                    "bad" => String::from("locked"),
                    s => s.to_string(),
                };
                if self.auth == "locked" {
                    self.connected = false;
                    self.status = if state == "bad" { if why.is_empty() { String::from("wrong name or token") } else { why.to_string() } } else { String::from("login required") };
                }
                if was_locked && self.auth != "locked" {
                    self.status = String::from("logged in");
                    // An invite is good once: it is used now.
                    self.invite.clear();
                }
                self.render_all();
            }
            // The page was opened from an invite link.
            ("invite", code, _) => {
                self.invite = code.to_string();
                self.render_view();
            }
            ("passkey", message, _) => {
                self.status = message.to_string();
                self.render_header();
            }
            ("upload", name, progress) => {
                self.status = format!("upload {name}: {progress}");
                self.render_header();
                if progress.starts_with("done") {
                    self.refresh(Pane::Files);
                    self.refresh(Pane::Store);
                }
            }
            _ => {}
        }
    }

    fn on_input(&mut self, name: &str, value: &str) {
        if name == "login-name" {
            self.login_name = value.to_string();
        } else if name == "filter" {
            let pane = self.pane;
            self.tables.get_mut(&pane).unwrap().filter = value.to_string();
            self.render_table();
        }
    }

    fn tick(&mut self) {
        if self.connected && self.pane.live() {
            self.refresh(self.pane);
        }
    }

    // --- rendering ---

    fn render_all(&self) {
        self.render_header();
        self.render_tabs();
        self.render_view();
    }

    fn render_header(&self) {
        let dot = if self.connected { "on" } else { "off" };
        let logout = if self.auth == "ok" && !self.user.is_empty() && self.user != "machine" {
            "<button data-ev=\"passkey:add\" class=\"small\">Add passkey</button><button data-ev=\"logout\" class=\"small\">Log out</button>"
        } else {
            ""
        };
        let who = if self.user.is_empty() || self.user == "machine" { String::new() } else { format!(" · <b>{}</b>", esc(&self.user)) };
        set_html("status", &format!("<span class=\"dot {dot}\"></span>{}{who}{}{logout}", esc(&self.node), if self.status.is_empty() { String::new() } else { format!(" · {}", esc(&self.status)) }));
    }

    fn render_tabs(&self) {
        let mut h = String::new();
        for p in PANES {
            let _ = write!(h, "<button class=\"tab{}\" data-ev=\"tab:{}\">{}</button>", if p == self.pane { " active" } else { "" }, p.key(), p.title());
        }
        set_html("tabs", &h);
    }

    fn render_view(&self) {
        let mut h = String::new();
        if self.auth == "locked" {
            let _ = write!(
                h,
                "<div class=\"login\"><h2>Log in to PrismOS</h2>{}\
                 <p class=\"muted\">New here? An admin's invite (a link, or a code for the box below) enrolls your passkey: your phone's, your computer's or a security key. There is nothing to type and nothing to remember; the session lasts thirty days.</p>\
                 <input id=\"invite\" data-in=\"invite\" placeholder=\"invite code ⏎\" autocomplete=\"off\" value=\"{}\"></div>",
                if self.invite.is_empty() {
                    String::from("<button data-ev=\"passkey:login\">Log in with a passkey</button>")
                } else {
                    String::from("<p>You have an invite.</p><button data-ev=\"passkey:enroll\">Enroll your passkey</button> <button data-ev=\"passkey:login\">Log in with a passkey</button>")
                },
                esc(&self.invite)
            );
            set_html("view", &h);
            return;
        }
        match self.pane {
            Pane::Terminal => {
                h.push_str("<div class=\"bar\"><span class=\"muted\">Programs run through procd with this tab as their console; output streams back here.</span><span class=\"grow\"></span><button data-ev=\"clear\">Clear</button></div>");
                h.push_str("<pre id=\"term-out\" class=\"term\"></pre>");
                h.push_str("<div class=\"cmdline\"><span class=\"prompt\">prism&gt;</span><input id=\"cmd\" data-in=\"cmd\" data-clear autocomplete=\"off\" spellcheck=\"false\" placeholder=\"command [@node]\"></div>");
                set_html("view", &h);
                self.render_term();
            }
            Pane::Files => {
                let t = &self.tables[&Pane::Files];
                h.push_str("<div class=\"bar\">");
                h.push_str(&breadcrumb(&self.path));
                let _ = write!(h, "<span class=\"muted\">{}</span>", esc(&self.usage));
                let _ = write!(h, "<span class=\"grow\"></span><input data-in=\"filter\" data-live placeholder=\"filter\" value=\"{}\">", esc(&t.filter));
                h.push_str("<input data-in=\"mkdir\" data-clear placeholder=\"new directory ⏎\"><input data-in=\"newfile\" data-clear placeholder=\"new file ⏎\">");
                h.push_str(&self.system_toggle());
                h.push_str("<button data-ev=\"upload:files\">Upload…</button><button data-ev=\"refresh:files\">Refresh</button></div>");
                h.push_str("<div id=\"table\"></div><div id=\"viewer\"></div>");
                set_html("view", &h);
                self.render_table();
                self.render_viewer();
            }
            p => {
                let t = &self.tables[&p];
                let _ = write!(h, "<div class=\"bar\"><span class=\"title\">{}</span><span class=\"grow\"></span><input data-in=\"filter\" data-live placeholder=\"filter\" value=\"{}\">", p.title(), esc(&t.filter));
                if p == Pane::Store {
                    let _ = write!(h, "<input data-in=\"query\" placeholder=\"tags: model -tmp, program:* installed ⏎\" value=\"{}\">", esc(&self.query));
                    h.push_str(&self.system_toggle());
                    h.push_str("<button data-ev=\"upload:store:file\">Upload object…</button><button data-ev=\"upload:store:model,gguf\">Upload model…</button>");
                }
                let _ = write!(h, "<button data-ev=\"refresh:{}\">Refresh</button></div>", p.key());
                // The system's configuration changes at the machine's console only.
                if p == Pane::Accounts {
                    h.push_str("<p class=\"note\">Accounts are changed at the machine's console: <code>user add|invite|del</code>.</p>");
                }
                if p == Pane::Packages {
                    h.push_str("<p class=\"note\">Packages are installed at the machine's console: <code>pkg install|remove</code>.</p>");
                }
                if p == Pane::Storage {
                    h.push_str("<p class=\"note\">ZFS pools on this machine's disks. A pool that another host left in use is mounted read-only: nothing on the disks says whether that host still has it. An admin who knows the host is gone can take the pool over.</p>");
                    if let Some([name, guid, host, txg, when, here]) = &self.takeover {
                        let _ = write!(
                            h,
                            "<div class=\"error\" id=\"takeover-confirm\"><p><b>Take over pool {}?</b></p><p>GUID {} · in use by host <b>{}</b> · last written {} (transaction group {}) · here: {}</p><p>If that host still has this pool, taking it over destroys it. The machine takes it only if it is still exactly as shown here and nothing writes to it for a few seconds.</p><p><button data-ev=\"takeover-yes\">Yes, host {} is gone: take it over</button> <button data-ev=\"takeover-no\">No</button></p></div>",
                            esc(name), esc(guid), esc(host), esc(&written(when)), esc(txg), esc(here), esc(host)
                        );
                    }
                    if !self.takeover_said.is_empty() {
                        let _ = write!(h, "<pre class=\"file\" id=\"takeover-said\">{}</pre>", esc(&self.takeover_said));
                    }
                }
                if p == Pane::Accounts && !self.notice.is_empty() {
                    let _ = write!(h, "<pre class=\"file\">{}</pre>", esc(&self.notice));
                }
                h.push_str("<div id=\"table\"></div>");
                if p == Pane::Store {
                    h.push_str("<div id=\"viewer\"></div>");
                }
                set_html("view", &h);
                self.render_table();
                if p == Pane::Store {
                    self.render_viewer();
                }
            }
        }
    }

    fn render_term(&self) {
        let mut h = esc(&self.term);
        if self.running.is_none() && !self.term.ends_with("prism> ") && !self.term.is_empty() {
            h.push_str("prism&gt; ");
        }
        set_html("term-out", &h);
        scroll("term-out");
    }

    /// The "Show system files" switch of the Files and Tags panes.
    fn system_toggle(&self) -> String {
        format!(
            "<button class=\"toggle{}\" data-ev=\"sys\" aria-pressed=\"{}\" title=\"Programs, packages, the web interface, Linux file systems, service homes, backups and other files of the machine\">{} Show system files</button>",
            if self.show_system { " on" } else { "" },
            self.show_system,
            if self.show_system { "☑" } else { "☐" }
        )
    }

    fn render_viewer(&self) {
        let close = "<button data-ev=\"closeview\">Close</button>";
        match &self.viewer {
            Some(View::Text(path, text)) => {
                set_html("viewer", &format!("<div class=\"bar\"><span class=\"title\">{}</span><span class=\"grow\"></span>{close}</div><pre class=\"file\">{}</pre>", esc(path), esc(text)));
            }
            Some(View::Media { title, url, kind, file }) => {
                set_html(
                    "viewer",
                    &format!(
                        "<div class=\"bar\"><span class=\"title\">{}</span><span class=\"grow\"></span><a class=\"button\" href=\"{}\" download=\"{}\">Download</a>{close}</div>{}",
                        esc(title),
                        esc(&url.replace("&inline=1", "")),
                        esc(file),
                        media_html(url, *kind, file)
                    ),
                );
            }
            None => set_html("viewer", ""),
        }
    }

    fn render_table(&self) {
        let pane = self.pane;
        if pane == Pane::Terminal {
            return;
        }
        let t = &self.tables[&pane];
        let cols = pane.columns();
        let mut h = String::new();
        if !t.error.is_empty() {
            let _ = write!(h, "<div class=\"error\">{}</div>", esc(&t.error));
        }
        let filter = t.filter.to_lowercase();
        // The system's rows stay out unless asked for (webd marks them).
        let system = |r: &Vec<String>| pane.system_col().is_some_and(|i| r.get(i).map(String::as_str) == Some("1"));
        let hidden = if self.show_system { 0 } else { t.rows.iter().filter(|r| system(r)).count() };
        let mut rows: Vec<&Vec<String>> =
            t.rows.iter().filter(|r| self.show_system || !system(r)).filter(|r| filter.is_empty() || r.iter().any(|c| c.to_lowercase().contains(&filter))).collect();
        if let Some((col, asc)) = t.sort {
            rows.sort_by(|a, b| {
                let (x, y) = (a.get(col).map(String::as_str).unwrap_or(""), b.get(col).map(String::as_str).unwrap_or(""));
                let ord = if pane.numeric(col) {
                    let (p, q) = (x.parse::<f64>().unwrap_or(f64::MAX), y.parse::<f64>().unwrap_or(f64::MAX));
                    p.partial_cmp(&q).unwrap_or(std::cmp::Ordering::Equal)
                } else {
                    x.cmp(y)
                };
                if asc { ord } else { ord.reverse() }
            });
        } else if pane == Pane::Files {
            rows.sort_by(|a, b| (a[0] != "d", a.get(2)).cmp(&(b[0] != "d", b.get(2))));
        }
        h.push_str("<table><thead><tr>");
        for (i, c) in cols.iter().enumerate() {
            let mark = match t.sort {
                Some((col, true)) if col == i => " ▲",
                Some((col, false)) if col == i => " ▼",
                _ => "",
            };
            let _ = write!(h, "<th data-ev=\"sort:{}:{i}\">{}{mark}</th>", pane.key(), esc(c));
        }
        h.push_str("<th></th></tr></thead><tbody>");
        for r in &rows {
            h.push_str("<tr>");
            match pane {
                Pane::Files => {
                    let (kind, size, name) = (r.first().map(String::as_str).unwrap_or(""), r.get(1).map(String::as_str).unwrap_or(""), r.get(2).map(String::as_str).unwrap_or(""));
                    let tags = r.get(4).map(String::as_str).unwrap_or("");
                    let shown = shown_tags(tags, self.show_system);
                    let owner = r.get(5).map(String::as_str).unwrap_or("");
                    let full = join(&self.path, name);
                    if kind == "d" {
                        let _ = write!(h, "<td>📁</td><td class=\"num\"></td><td><a data-ev=\"cd:{}\">{}/</a></td><td></td><td></td><td class=\"actions\"><button data-ev=\"rm:{}/\">Remove</button></td>", esc(&full), esc(name), esc(&full));
                        let _ = size;
                    } else {
                        let id = r.get(3).map(String::as_str).unwrap_or("0");
                        let has = |t: &str| tags.split(',').any(|x| x == t);
                        let toggle = |t: &str, on: &str, off: &str| if has(t) { format!("<button data-ev=\"tagoff:{id}:{t}\">{off}</button>") } else { format!("<button data-ev=\"tagon:{id}:{t}\">{on}</button>") };
                        let share = format!("{}{}", toggle("public", "Make public", "Unpublish"), toggle("shared", "Share", "Unshare"));
                        let icon = match media::kind(name) {
                            Kind::Image | Kind::Svg => "🖼️",
                            Kind::Video => "🎞️",
                            Kind::Audio => "🎵",
                            Kind::Other => "📄",
                        };
                        let _ = write!(h, "<td>{icon}</td><td class=\"num\">{}</td><td><a data-ev=\"cat:{}\">{}</a></td><td class=\"muted\">{}</td><td class=\"muted\">{}</td><td class=\"actions\"><a class=\"button\" href=\"/file?path={}\" download=\"{}\">Download</a>{share}<button data-ev=\"rm:{}\">Delete</button></td>", esc(size), esc(&full), esc(name), esc(&shown), esc(owner), esc(&url_encode(&full)), esc(name), esc(&full));
                    }
                }
                _ => {
                    for (i, c) in r.iter().enumerate().take(cols.len()) {
                        let class = if pane.numeric(i) { " class=\"num\"" } else { "" };
                        let shown = if pane == Pane::Store && i == 5 && c.len() > 16 {
                            format!("{}…", &c[..16])
                        } else if pane.tags_col() == Some(i) {
                            shown_tags(c, self.show_system)
                        } else {
                            c.clone()
                        };
                        let shown = if pane == Pane::Storage && i == 4 {
                            written(c)
                        } else if pane == Pane::Storage && i == 5 {
                            String::from(match c.as_str() {
                                "exported" => "exported (free to mount)",
                                "ours" => "in use by this machine",
                                "in-use" => "in use by another host",
                                other => other,
                            })
                        } else if pane == Pane::Storage && i == 6 {
                            String::from(match c.as_str() {
                                "-" => "not mounted",
                                "read-only" if r.get(5).map(String::as_str) == Some("in-use") => "read-only (another host left it in use)",
                                other => other,
                            })
                        } else {
                            shown
                        };
                        let title = if pane == Pane::Store && i == 5 { format!(" title=\"{}\"", esc(c)) } else { String::new() };
                        let _ = write!(h, "<td{class}{title}>{}</td>", esc(&shown));
                    }
                    for _ in r.len()..cols.len() {
                        h.push_str("<td></td>");
                    }
                    h.push_str("<td class=\"actions\">");
                    match pane {
                        Pane::Processes => {
                            let _ = write!(h, "<button data-ev=\"kill:{}:{}\">Kill</button>", esc(&r[0]), esc(r.get(1).map(String::as_str).unwrap_or("")));
                        }
                        Pane::Packages => {
                            let name = esc(&r[0]);
                            if r.get(2).map(String::as_str) == Some("program") || r.get(2).map(String::as_str) == Some("linux") {
                                let _ = write!(h, "<button data-ev=\"run:{name}\">Run</button>");
                            }
                        }
                        Pane::Nodes => {
                            let _ = write!(h, "<button data-ev=\"run:nodes:{}\">nodes here</button>", esc(&r[0]));
                        }
                        Pane::Accounts => {
                        }
                        Pane::Storage => {
                            if r.get(5).map(String::as_str) == Some("in-use") {
                                let _ = write!(h, "<button data-ev=\"takeover:{}\">Take over…</button>", esc(&r[1]));
                            }
                        }
                        Pane::Store => {
                            let id = r[0].as_str();
                            let name = r.get(2).map(String::as_str).unwrap_or("");
                            let file = name.rsplit('/').next().filter(|n| !n.is_empty() && !n.starts_with('#')).map(String::from).unwrap_or_else(|| format!("node-{}.bin", id.trim_start_matches('#').replace('@', "-")));
                            if media::kind(name) != Kind::Other {
                                let _ = write!(h, "<button data-ev=\"view:{}:{}\">View</button>", esc(id), esc(name));
                            }
                            let _ = write!(h, "<a class=\"button\" href=\"/object?id={}\" download=\"{}\">Download</a>", esc(&url_encode(id)), esc(&file));
                        }
                        _ => {}
                    }
                    h.push_str("</td>");
                }
            }
            h.push_str("</tr>");
        }
        h.push_str("</tbody></table>");
        let hidden = if hidden > 0 { format!(" · {hidden} system {} hidden", if hidden == 1 { "entry" } else { "entries" }) } else { String::new() };
        let _ = write!(h, "<div class=\"muted foot\">{} of {} rows{hidden}{}</div>", rows.len(), t.rows.len(), if t.loaded { "" } else { " · loading" });
        set_html("table", &h);
    }
}

/// Seconds since 1970 as `2026-12-22 14:05 UTC` (Storage: when a pool was last written).
fn written(seconds: &str) -> String {
    let Ok(s) = seconds.parse::<u64>() else { return seconds.to_string() };
    if s == 0 {
        return String::from("-");
    }
    // Days to a civil date (Howard Hinnant's algorithm).
    let (days, rest) = (s / 86400, s % 86400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rest / 3600, rest % 3600 / 60)
}

fn normalize(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

fn breadcrumb(path: &str) -> String {
    let mut h = String::from("<span class=\"crumbs\"><a data-ev=\"cd:/\">/</a>");
    let mut acc = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(seg);
        let _ = write!(h, "<a data-ev=\"cd:{}\">{}</a>/", esc(&acc), esc(seg));
    }
    h.push_str("</span>");
    let _ = write!(h, "<input data-in=\"path\" value=\"{}\" placeholder=\"path ⏎\">", esc(path));
    h
}

thread_local! {
    static APP: RefCell<App> = RefCell::new(App::new());
}

// --- the ABI ----------------------------------------------------------------------------------------

/// A buffer the host fills before `ui_event`; ownership passes back with the event.
#[unsafe(no_mangle)]
pub extern "C" fn ui_alloc(len: usize) -> *mut u8 {
    let mut v: Vec<u8> = Vec::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[unsafe(no_mangle)]
pub extern "C" fn ui_init() {
    APP.with(|a| a.borrow().render_all());
}

/// Event kinds: 1 text message, 2 binary message, 3 click (`data-ev`), 4 Enter in an input
/// (`name\tvalue`), 5 input changed (`name\tvalue`), 6 socket open, 7 socket closed.
#[unsafe(no_mangle)]
pub extern "C" fn ui_event(kind: u32, ptr: *mut u8, len: usize) {
    // SAFETY: ptr came from ui_alloc(len) and the host wrote len bytes.
    let data = unsafe { Vec::from_raw_parts(ptr, len, len.max(1)) };
    APP.with(|a| {
        let mut app = a.borrow_mut();
        match kind {
            1 => app.on_text(&String::from_utf8_lossy(&data)),
            2 => app.on_binary(&data),
            3 => app.on_click(&String::from_utf8_lossy(&data)),
            4 | 5 => {
                let s = String::from_utf8_lossy(&data).into_owned();
                let (name, value) = s.split_once('\t').unwrap_or((&s, ""));
                if kind == 4 { app.on_enter(name, value) } else { app.on_input(name, value) }
            }
            6 => app.on_open(),
            7 => app.on_close(),
            8 => app.on_host(&String::from_utf8_lossy(&data)),
            _ => {}
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn ui_tick() {
    APP.with(|a| a.borrow_mut().tick());
}
