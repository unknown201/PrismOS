// The thin host of the PrismOS web interface: loads app.wasm, hands it DOM events and
// WebSocket messages as UTF-8 byte ranges, and sets the HTML it renders. Everything else
// lives in the WASM module (ui/src/lib.rs).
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
      if (id === "view") { const cmd = document.getElementById("cmd"); if (cmd) cmd.focus(); }
    },
    js_send(ptr, len) { if (ws && ws.readyState === 1) ws.send(str(ptr, len)); },
    js_scroll(idPtr, idLen) { const el = document.getElementById(str(idPtr, idLen)); if (el) el.scrollTop = el.scrollHeight; },
    js_log(ptr, len) { console.log(str(ptr, len)); },
  },
};

function connect() {
  ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  ws.binaryType = "arraybuffer";
  ws.onopen = () => pass(6, "");
  ws.onmessage = (e) => { if (typeof e.data === "string") pass(1, e.data); else pass(2, new Uint8Array(e.data)); };
  ws.onclose = () => { pass(7, ""); setTimeout(connect, 2000); };
  ws.onerror = () => ws.close();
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
  connect();
}).catch((e) => { document.getElementById("view").textContent = "failed to load app.wasm: " + e; });
