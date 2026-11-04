// The thin host of the PrismOS web interface: loads app.wasm, hands it DOM events and
// WebSocket messages as UTF-8 byte ranges, and sets the HTML it renders. Logging in,
// uploading and downloading are HTTP, so the browser carries the cookie and streams the
// file. Everything else lives in the WASM module (ui/src/lib.rs).
"use strict";
let wasm = null, ws = null;
const enc = new TextEncoder(), dec = new TextDecoder();

function str(ptr, len) { return dec.decode(new Uint8Array(wasm.memory.buffer, ptr, len)); }

// Pass a string or byte array to the module as an event.
function pass(kind, data) {
  if (!wasm) return;
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  const ptr = wasm.ui_alloc(bytes.length);
  new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
  wasm.ui_event(kind, ptr, bytes.length);
}

const imports = {
  env: {
    js_html(idPtr, idLen, htmlPtr, htmlLen) {
      const id = str(idPtr, idLen);
      const el = document.getElementById(id);
      if (!el) return;
      el.innerHTML = str(htmlPtr, htmlLen);
      if (id === "view") { const n = document.getElementById("login-name"); const f = document.getElementById("cmd") || (n && !n.value ? n : document.getElementById("login")); if (f) f.focus(); }
    },
    js_send(ptr, len) { if (ws && ws.readyState === 1) ws.send(str(ptr, len)); },
    js_scroll(idPtr, idLen) { const el = document.getElementById(str(idPtr, idLen)); if (el) el.scrollTop = el.scrollHeight; },
    js_log(ptr, len) { console.log(str(ptr, len)); },
    // POST `name\ntoken`; empty logs out. The module hears `auth\tok|bad\t<why>|locked`.
    js_login(ptr, len) {
      const body = str(ptr, len);
      fetch(body === "" ? "/logout" : "/login", { method: "POST", body: body }).then((r) => {
        if (body === "") { if (ws) ws.close(); start(); return; }
        if (r.status === 204) { pass(8, "auth\tok"); connect(); } else { r.text().then((t) => pass(8, "auth\tbad\t" + t.trim())); }
      }).catch(() => pass(8, "auth\tbad"));
    },
    // Passkeys (WebAuthn), the only way people log in: "login", "add\t<label>" for the
    // signed-in person, or "enroll\t<invite code>" for a new person's first passkey. webd only
    // carries these messages; authd checks them. The module hears `auth\tok|bad\t<why>` after
    // a login or an enrollment and `passkey\t<message>` after an addition.
    js_passkey(ptr, len) {
      const [what, arg] = str(ptr, len).split("\t");
      const enroll = what === "enroll";
      const login = what === "login" || enroll;
      const label = enroll ? "" : arg;
      const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const fail = (e) => pass(8, login ? "auth\tbad\t" + e : "passkey\t" + e);
      if (!window.PublicKeyCredential) return fail("this browser offers no passkeys here (WebAuthn needs https or localhost)");
      const post = (url, body) => fetch(url, { method: "POST", body: body });
      // An admin's new passkey also unlocks nodes when its provider offers PRF (setup
      // proposal S4): a second touch evaluates PRF for a fresh salt, and authd keeps a key
      // slot. Anyone else's options request is refused, and nothing is asked.
      let made = null;
      const slot = () => (made ? post("/passkey/options?purpose=slot", "") : Promise.resolve(null))
        .then((r) => (r && r.ok ? r.json() : null))
        .then((o) => {
          if (!o) return null;
          const salt = crypto.getRandomValues(new Uint8Array(32));
          return navigator.credentials.get({ publicKey: { challenge: unb64(o.challenge), rpId: o.rpId, userVerification: "preferred", timeout: 120000,
              allowCredentials: [{ type: "public-key", id: made }], extensions: { prf: { eval: { first: salt } } } } })
            .then((c) => {
              const x = c.getClientExtensionResults();
              const prf = x.prf && x.prf.results && x.prf.results.first;
              if (!prf) return "this passkey logs in but offers no PRF, so it cannot unlock nodes";
              return post("/passkey/slot", [b64(c.rawId), b64(c.response.clientDataJSON), b64(c.response.authenticatorData), b64(c.response.signature), b64(salt), b64(prf)].join("\n"))
                .then((r) => r.text()).then((t) => t.trim());
            });
        })
        .catch(() => "no key slot (the passkey was not touched again)");
      post("/passkey/options?purpose=" + (enroll ? "enroll" : login ? "login" : "register"), enroll ? arg : "")
        .then((r) => (r.ok ? r.json() : r.text().then((t) => Promise.reject(t.trim()))))
        .then((o) => login && !enroll
          ? navigator.credentials.get({ publicKey: { challenge: unb64(o.challenge), rpId: o.rpId, userVerification: "preferred", timeout: 120000 } })
              .then((c) => post("/passkey/login", [b64(c.rawId), b64(c.response.clientDataJSON), b64(c.response.authenticatorData), b64(c.response.signature)].join("\n")))
          : navigator.credentials.create({ publicKey: {
              challenge: unb64(o.challenge), rp: { id: o.rpId, name: "PrismOS" },
              user: { id: unb64(o.userId), name: o.userName, displayName: o.userName },
              pubKeyCredParams: [{ type: "public-key", alg: -7 }],
              authenticatorSelection: { residentKey: "required", userVerification: "preferred" },
              extensions: { prf: {} },
              attestation: "none", timeout: 120000 } })
              .then((c) => { made = c.rawId; return post("/passkey/register", [label || "", b64(c.response.clientDataJSON), b64(c.response.attestationObject), enroll ? arg : ""].join("\n")); }))
        .then((r) => {
          if (r.status >= 300) return r.text().then((t) => fail(t.trim()));
          if (login && !enroll) { pass(8, "auth\tok"); connect(); return null; }
          return r.text().then((t) => {
            if (!enroll) pass(8, "passkey\t" + t.trim());
            return slot().then((s) => {
              if (enroll) { pass(8, "auth\tok"); connect(); }
              if (s) pass(8, "passkey\t" + s);
            });
          });
        })
        .catch((e) => fail(typeof e === "string" ? e : (e && e.name === "NotAllowedError" ? "cancelled" : (e && e.message) || "failed")));
    },
    // Pick a file and PUT it to url + its name; progress and the result come back as events.
    js_upload(ptr, len) {
      const url = str(ptr, len);
      const inp = document.createElement("input");
      inp.type = "file";
      inp.onchange = () => {
        const f = inp.files[0];
        if (!f) return;
        const x = new XMLHttpRequest();
        x.open("PUT", url + encodeURIComponent(f.name));
        x.upload.onprogress = (e) => pass(8, "upload\t" + f.name + "\t" + (e.lengthComputable ? Math.round(100 * e.loaded / e.total) + "%" : "sending"));
        x.onload = () => pass(8, "upload\t" + f.name + "\t" + (x.status < 300 ? "done: " + x.responseText.trim() : "failed: " + x.status + " " + x.responseText.trim()));
        x.onerror = () => pass(8, "upload\t" + f.name + "\tfailed");
        x.send(f);
      };
      inp.click();
    },
  },
};

function connect() {
  ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  ws.binaryType = "arraybuffer";
  ws.onopen = () => pass(6, "");
  ws.onmessage = (e) => { if (typeof e.data === "string") pass(1, e.data); else pass(2, new Uint8Array(e.data)); };
  ws.onclose = () => { pass(7, ""); setTimeout(start, 2000); };
  ws.onerror = () => ws.close();
}

// Ask whether this browser may connect; a locked node shows the login pane instead.
function start() {
  fetch("/auth").then((r) => {
    // A node with a certificate is used over TLS; plain HTTP stays for localhost tests.
    const local = location.hostname === "127.0.0.1" || location.hostname === "localhost";
    if (location.protocol === "http:" && r.headers.get("X-Prism-Https") === "1" && !local) {
      location.replace("https://" + location.hostname + "/");
      return "moving";
    }
    return r.text();
  }).then((t) => { if (t === "moving") return; pass(8, "auth\t" + t); if (t === "ok") connect(); }).catch(() => setTimeout(start, 2000));
}

document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-ev]");
  if (t) { e.preventDefault(); pass(3, t.dataset.ev); }
});
document.addEventListener("keydown", (e) => {
  const t = e.target;
  if (e.key === "Enter" && t.dataset && t.dataset.in !== undefined) {
    pass(4, t.dataset.in + "\t" + t.value);
    if (t.dataset.clear !== undefined) t.value = "";
  }
});
document.addEventListener("input", (e) => {
  const t = e.target;
  if (t.dataset && t.dataset.live !== undefined) pass(5, t.dataset.in + "\t" + t.value);
});
setInterval(() => { if (wasm) wasm.ui_tick(); }, 2000);

fetch("app.wasm").then((r) => r.arrayBuffer()).then((buf) => WebAssembly.instantiate(buf, imports)).then((r) => {
  wasm = r.instance.exports;
  wasm.ui_init();
  // An invite link (`#invite=CODE`): the login pane offers to enroll a passkey with it.
  const m = location.hash.match(/invite=([A-Za-z0-9-]+)/);
  if (m) { pass(8, "invite\t" + m[1]); history.replaceState(null, "", location.pathname); }
  start();
}).catch((e) => { document.getElementById("view").textContent = "failed to load app.wasm: " + e; });
