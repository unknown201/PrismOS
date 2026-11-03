//! Who may see and change what in this store (user access U2, spec Section 5.9).
//!
//! The caller is the principal in the badge of the capability a request came through
//! (`prism_abi::auth`): `system` and `console` act for the machine and pass every check; a
//! person is known from the access table this node's `authd` sends (`store::ACCESS`);
//! `node` (a request from another node without an identity) and principals the table does
//! not name are guests.
//!
//! - **Owner.** Every node has one: the principal that created it (the machine for
//!   everything the services make). The owner may read, write, share (tag, untag) and
//!   delete it. Admins (`role:admin`) may do everything.
//! - **Readable by everyone:** nodes tagged `public` and the machine's own files (an
//!   identity tag: `program:`, `manifest:`, `firmware:`, `cuda:`, `rootfs:`, `ui:`,
//!   `package:`, `doc:`).
//! - **Read and write by people:** `shared` (every person), `share:<name>` (that person, or
//!   that group's members), and the tags of `allow read|write tag:<t>` rules; `deny` rules
//!   take any of that away again (not from the owner).
//! - **Invisible otherwise:** absent from FIND and LIST and ENOENT on every lookup, so
//!   neither a node's aliases nor its id leak. A folder shows when it holds something the
//!   caller may read (or leads to the caller's home).
//! - **Places and tags.** A person's aliases live in their home, `/home/<name>` (`~`);
//!   everything else is the machine's to arrange. The tags the machine trusts when it looks
//!   things up (`store::machine_tag`: identity tags, `installed`, `principal`, `policy`,
//!   `workload`, backups, ...) are the machine's and admins' to set.
//! - **Handles** belong to the principal that opened them.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use prism_abi::{auth, store as s};

#[derive(Clone, Debug, Default)]
pub struct Person {
    pub id: u32,
    pub name: String,
    pub admin: bool,
    /// The person's name and their groups' (`share:<name>`).
    pub names: Vec<String>,
    pub read: Vec<String>,
    pub read_deny: Vec<String>,
    pub write: Vec<String>,
    pub write_deny: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// `system` or `console`.
    Machine,
    /// A person with `role:admin`.
    Admin,
    Person,
    /// `node`, or a principal the access table does not know.
    Guest,
}

#[derive(Clone, Copy, Debug)]
pub struct Caller {
    pub class: Class,
    pub principal: u32,
    idx: usize,
}

impl Caller {
    /// May do everything (the machine or an admin).
    pub fn full(&self) -> bool {
        matches!(self.class, Class::Machine | Class::Admin)
    }
}

#[derive(Default)]
pub struct Access {
    people: Vec<Person>,
    staging: Vec<u8>,
    /// Open handles and the principal that opened each.
    handles: BTreeMap<u64, u32>,
}

fn list(field: &str) -> Vec<String> {
    field.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect()
}

fn has(list: &[String], t: &str) -> bool {
    list.iter().any(|x| x == t || x == "*")
}

impl Access {
    pub fn caller(&self, badge: u64) -> Caller {
        let p = auth::principal_of(badge);
        let class = match p {
            auth::P_SYSTEM | auth::P_CONSOLE => Class::Machine,
            _ => match self.people.iter().position(|x| x.id == p) {
                Some(i) if p >= auth::P_FIRST => {
                    let class = if self.people[i].admin { Class::Admin } else { Class::Person };
                    return Caller { class, principal: p, idx: i };
                }
                _ => Class::Guest,
            },
        };
        Caller { class, principal: p, idx: 0 }
    }

    fn person(&self, c: Caller) -> Option<&Person> {
        matches!(c.class, Class::Admin | Class::Person).then(|| &self.people[c.idx])
    }

    /// The name STAT shows for an owner.
    pub fn name_of(&self, owner: u32) -> String {
        match owner {
            auth::P_SYSTEM | auth::P_CONSOLE => String::from("system"),
            auth::P_NODE => String::from("node"),
            id => self.people.iter().find(|p| p.id == id).map(|p| p.name.clone()).unwrap_or_else(|| alloc::format!("#{id}")),
        }
    }

    /// A person's home folder.
    pub fn home(&self, c: Caller) -> Option<String> {
        self.person(c).map(|p| alloc::format!("/home/{}", p.name))
    }

    /// `~` at the start of a path is the caller's home (the root for the machine and guests).
    pub fn expand(&self, c: Caller, path: &str) -> String {
        let t = path.trim();
        let Some(rest) = t.strip_prefix('~') else { return String::from(t) };
        if !(rest.is_empty() || rest.starts_with('/')) {
            return String::from(t);
        }
        match self.home(c) {
            Some(h) => alloc::format!("{h}{rest}"),
            None if rest.is_empty() => String::from("/"),
            None => String::from(rest),
        }
    }

    /// Whether the caller may make, move or remove aliases and folders at `path` (normalised).
    pub fn in_area(&self, c: Caller, path: &str) -> bool {
        if c.full() {
            return true;
        }
        match self.home(c) {
            Some(h) => path == h || path.strip_prefix(h.as_str()).is_some_and(|r| r.starts_with('/')),
            None => false,
        }
    }

    /// Whether a folder lies on the way to the caller's home or inside it (always shown).
    pub fn toward_home(&self, c: Caller, path: &str) -> bool {
        let Some(h) = self.home(c) else { return false };
        path == "/" || path == h || self.in_area(c, path) || h.strip_prefix(path).is_some_and(|r| r.starts_with('/'))
    }

    fn shared_with(p: &Person, t: &str) -> bool {
        t == s::SHARED || t.strip_prefix(s::SHARE_PREFIX).is_some_and(|n| p.names.iter().any(|x| x == n))
    }

    pub fn can_read(&self, c: Caller, owner: u32, tags: &[String]) -> bool {
        match c.class {
            Class::Machine | Class::Admin => true,
            Class::Guest => tags.iter().any(|t| t == s::PUBLIC) || s::system_file(tags),
            Class::Person => {
                if owner == c.principal {
                    return true;
                }
                let p = &self.people[c.idx];
                if p.read_deny.iter().any(|x| x == "*") || tags.iter().any(|t| has(&p.read_deny, t)) {
                    return false;
                }
                s::system_file(tags)
                    || p.read.iter().any(|x| x == "*")
                    || p.write.iter().any(|x| x == "*")
                    || tags.iter().any(|t| t == s::PUBLIC || Self::shared_with(p, t) || has(&p.read, t) || has(&p.write, t))
            }
        }
    }

    pub fn can_write(&self, c: Caller, owner: u32, tags: &[String]) -> bool {
        match c.class {
            Class::Machine | Class::Admin => true,
            Class::Guest => false,
            Class::Person => {
                if owner == c.principal {
                    return true;
                }
                // The machine's files change only by installing packages.
                if s::system_file(tags) {
                    return false;
                }
                let p = &self.people[c.idx];
                if p.write_deny.iter().any(|x| x == "*") || tags.iter().any(|t| has(&p.write_deny, t)) {
                    return false;
                }
                p.write.iter().any(|x| x == "*") || tags.iter().any(|t| Self::shared_with(p, t) || has(&p.write, t))
            }
        }
    }

    /// Tags, aliases elsewhere and deletion: the owner's (and admins').
    pub fn can_share(&self, c: Caller, owner: u32) -> bool {
        c.full() || (c.class == Class::Person && owner == c.principal)
    }

    /// May the caller add or remove this tag (on a node it may share)?
    pub fn may_tag(&self, c: Caller, tag: &str) -> bool {
        c.full() || (c.class == Class::Person && !s::machine_tag(tag))
    }

    /// The owner recorded for a node this caller creates.
    pub fn owner_for(&self, c: Caller, machine: u32) -> Option<u32> {
        match c.class {
            Class::Machine => Some(machine),
            Class::Admin | Class::Person => Some(c.principal),
            Class::Guest => None,
        }
    }

    pub fn opened(&mut self, handle: u64, c: Caller) {
        self.handles.insert(handle, c.principal);
    }

    pub fn closed(&mut self, handle: u64) {
        self.handles.remove(&handle);
    }

    /// A handle is used by whoever opened it (and by the machine).
    pub fn may_use(&self, handle: u64, c: Caller) -> bool {
        c.class == Class::Machine || self.handles.get(&handle) == Some(&c.principal)
    }

    /// A piece of the access table; true when the table was complete and replaced.
    pub fn load(&mut self, off: usize, total: usize, piece: &[u8]) -> bool {
        if off == 0 {
            self.staging.clear();
        }
        if self.staging.len() != off {
            // A piece went missing: wait for the next table.
            self.staging.clear();
            return false;
        }
        self.staging.extend_from_slice(piece);
        if self.staging.len() < total {
            return false;
        }
        let text = String::from_utf8_lossy(&self.staging).into_owned();
        self.staging.clear();
        let mut people = Vec::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 8 {
                continue;
            }
            let Ok(id) = f[0].parse::<u32>() else { continue };
            if id < auth::P_FIRST || f[1].is_empty() || f[1].contains('/') {
                continue;
            }
            people.push(Person {
                id,
                name: String::from(f[1]),
                admin: f[2] == "1",
                names: list(f[3]),
                read: list(f[4]),
                read_deny: list(f[5]),
                write: list(f[6]),
                write_deny: list(f[7]),
            });
        }
        self.people = people;
        true
    }

    pub fn people(&self) -> usize {
        self.people.len()
    }
}
