//! The local CA on the gate's LAN address (plain HTTP), once the cluster has a name and its
//! certificate: a page where a person types the trust code `cluster setup` printed at a
//! console and downloads the cluster's CA certificate to install on their device.
use alloc::{string::String, vec::Vec};
use prism_web::{certs, http};

/// The paths this page answers on a plain-HTTP request to the gate's address.
pub fn path(p: &str) -> bool {
    p == "/" || p == "/trust" || p.starts_with("/trust/")
}

pub fn handle(method: &str, path: &str, body: &[u8], base: &str) -> Vec<u8> {
    let text = |status: &str, t: &str| http::response_with(status, "text/plain; charset=utf-8", "Cache-Control: no-store\r\n", t.as_bytes());
    match (method, path) {
        ("GET", "/" | "/trust") => http::response_with("200 OK", "text/html", "Cache-Control: no-store\r\n", include_bytes!("trust.html")),
        // No secrets: the names the page tells the person to point at this address.
        ("GET", "/trust/info") => text(
            "200 OK",
            &alloc::format!(
                "name {base}\nadmin {}\nsignin {}\naddress {}\n",
                prism_web::login::admin(base),
                prism_web::login::signin(base),
                super::setup::address()
            ),
        ),
        ("POST", "/trust/ca") => {
            let code: String = String::from_utf8_lossy(body).chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if code.is_empty() {
                return text("403 Forbidden", "type the trust code `cluster setup` printed at a console");
            }
            let fp = match super::setup::cluster_call(&alloc::format!("trust-ca {code}")) {
                Ok(t) => t.lines().find_map(|l| l.strip_prefix("sha256 ")).map(String::from).unwrap_or_default(),
                Err(e) => return text("403 Forbidden", &e),
            };
            match certs::read_record("cluster-ca") {
                Some(pem) => {
                    let head = alloc::format!(
                        "Cache-Control: no-store\r\nContent-Disposition: attachment; filename=\"prismos-cluster-ca.crt\"\r\nX-Prism-Ca-Sha256: {fp}\r\n"
                    );
                    http::response_with("200 OK", "application/x-x509-ca-cert", &head, pem.as_bytes())
                }
                None => text("404 Not Found", "the cluster has no local CA certificate"),
            }
        }
        _ => text("404 Not Found", "no route\n"),
    }
}
