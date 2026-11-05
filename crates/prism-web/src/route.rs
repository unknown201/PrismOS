//! Route policy shared by the gate and the administrator's command.
use alloc::{
    string::{String, ToString},
    vec::Vec,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub host: String,
    pub app: String,
    pub path: String,
    pub workload: String,
    pub port: u16,
    pub auth: String,
    pub allow: String,
    pub lan: bool,
    pub strip: bool,
    pub trust: String,
}

pub fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && !s.starts_with('-') && !s.ends_with('-') && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A route's path: plain characters only (requests are matched after `proxy::normalize`).
pub fn path(s: &str) -> bool {
    request_path(s) && !s.contains('%')
}

/// A request's path after `proxy::normalize`: absolute, ASCII, no dot segments.
pub fn request_path(s: &str) -> bool {
    s.starts_with('/')
        && !s.starts_with("//")
        && !s.contains(['\\', '#'])
        && !s.bytes().any(|b| b <= 32 || b >= 127)
        && !s.split('/').any(|v| v == "." || v == "..")
}

impl Route {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut fields = Vec::new();
        for line in text.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#')) {
            let (k, v) = line.split_once('=').ok_or("expected key = value")?;
            let (k, v) = (k.trim(), v.trim());
            if fields.iter().any(|(key, _)| *key == k) {
                return Err("duplicate route field".into());
            }
            if !["host", "app", "path", "to", "auth", "allow", "expose", "strip", "trust", "session"].contains(&k) {
                return Err(alloc::format!("unknown route field: {k}"));
            }
            fields.push((k, v));
        }
        let get = |k| fields.iter().find(|(key, _)| *key == k).map(|(_, v)| *v).unwrap_or("");
        let host = get("host");
        if !(label(host) || host == "@") || host == "auth" || host == "admin" {
            return Err("invalid or reserved host (auth/admin are reserved for G4)".into());
        }
        let target = get("to").strip_prefix("workload:").ok_or("G3 targets must be internal workloads: workload:<name>:<port>")?;
        let (workload, port) = target.split_once(':').ok_or("target needs a port")?;
        let port = port.parse::<u16>().ok().filter(|p| *p != 0).ok_or("invalid port")?;
        if !label(workload) {
            return Err("invalid workload name".into());
        }
        let app = if get("app").is_empty() { workload } else { get("app") };
        let prefix = if get("path").is_empty() { "/" } else { get("path") };
        if !label(app) || !path(prefix) || prefix.contains('?') {
            return Err("invalid app or path".into());
        }
        let auth = if get("auth").is_empty() { "prism" } else { get("auth") };
        if !["public", "prism", "github", "google", "microsoft"].contains(&auth) && !auth.strip_prefix("oidc:").is_some_and(label) {
            return Err("invalid authentication provider".into());
        }
        if !["", "gate"].contains(&get("session")) {
            return Err("app sessions require G4".into());
        }
        if !["", "lan", "internet"].contains(&get("expose")) || !["", "yes", "no"].contains(&get("strip")) {
            return Err("invalid expose or strip setting".into());
        }
        if !get("trust").is_empty() && !label(get("trust")) {
            return Err("invalid trust app".into());
        }
        Ok(Self {
            host: host.into(),
            app: app.into(),
            path: prefix.into(),
            workload: workload.into(),
            port,
            auth: auth.into(),
            allow: get("allow").into(),
            lan: get("expose") != "internet",
            strip: get("strip") == "yes",
            trust: get("trust").into(),
        })
    }

    pub fn render(&self) -> String {
        alloc::format!(
            "host = {}\napp = {}\npath = {}\nto = workload:{}:{}\nauth = {}\nallow = {}\nexpose = {}\nstrip = {}\ntrust = {}\n",
            self.host,
            self.app,
            self.path,
            self.workload,
            self.port,
            self.auth,
            self.allow,
            if self.lan { "lan" } else { "internet" },
            if self.strip { "yes" } else { "no" },
            self.trust
        )
    }

    pub fn hostname(&self, base: &str) -> String {
        if self.host == "@" { base.to_string() } else { alloc::format!("{}.{base}", self.host) }
    }
    pub fn matches(&self, host: &str, target: &str, base: &str) -> bool {
        let p = target.split('?').next().unwrap_or("");
        self.hostname(base) == host && (p == self.path || p.strip_prefix(&self.path).is_some_and(|r| self.path.ends_with('/') || r.starts_with('/')))
    }
}

pub fn validate(routes: &[Route]) -> Result<(), String> {
    for (i, a) in routes.iter().enumerate() {
        for b in &routes[..i] {
            if a.host == b.host {
                if a.path == b.path {
                    return Err("duplicate host/path".into());
                }
                if a.app != b.app && !(a.trust == b.app && b.trust == a.app) {
                    return Err("independent applications cannot share an origin; declare mutual trust explicitly".into());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_policy() {
        let a = Route::parse("host = site\nto = workload:one:80\nauth = public").unwrap();
        let mut b = Route::parse("host = site\npath = /api\nto = workload:two:80").unwrap();
        assert!(validate(&[a.clone(), b.clone()]).is_err());
        b.app = a.app.clone();
        assert!(validate(&[a.clone(), b.clone()]).is_ok());
        assert!(!b.matches("site.example.test", "/apix", "example.test"));
        assert!(b.matches("site.example.test", "/api/x?q=1", "example.test"));
        assert_eq!(Route::parse(&a.render()).unwrap(), a);
        assert!(Route::parse("host = auth\nto = workload:one:80").is_err());
    }
}
