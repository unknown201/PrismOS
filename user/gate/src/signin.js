"use strict";
const $ = id => document.getElementById(id);
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
async function post(path, body = "") {
  const r = await fetch(path, {method:"POST", body});
  if (!r.ok) throw new Error(await r.text());
  return r;
}
async function refresh(continueLogin = false) {
  const [name, admin] = (await (await fetch("/session", {cache:"no-store"})).text()).split("\n");
  $("status").textContent = name ? `Signed in as ${name}` : "Sign in with your passkey.";
  $("account").hidden = !name;
  $("login").hidden = !!name;
  $("admin").href = admin;
  if (continueLogin && name && location.pathname === "/authorize") location.reload();
}
async function slot(id) {
  const o = await (await post("/passkey/options?purpose=slot")).json();
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const publicKey = {challenge:unb64(o.challenge), rpId:o.rpId, userVerification:"preferred", timeout:120000,
    extensions:{prf:{eval:{first:salt}}}};
  if (id) publicKey.allowCredentials = [{type:"public-key", id}];
  const c = await navigator.credentials.get({publicKey});
  const prf = c.getClientExtensionResults().prf?.results?.first;
  if (!prf) throw new Error("This passkey does not support node unlock (PRF).");
  $("message").textContent = await (await post("/passkey/slot", [c.rawId,c.response.clientDataJSON,c.response.authenticatorData,c.response.signature,salt,prf].map(b64).join("\n"))).text();
}
async function ceremony(purpose) {
  const invite = $("invite").value.trim();
  const o = await (await post("/passkey/options?purpose=" + purpose, purpose === "enroll" ? invite : "")).json();
  if (purpose === "login") {
    const c = await navigator.credentials.get({publicKey:{challenge:unb64(o.challenge),rpId:o.rpId,userVerification:"preferred",timeout:120000}});
    await post("/passkey/login",[c.rawId,c.response.clientDataJSON,c.response.authenticatorData,c.response.signature].map(b64).join("\n"));
  } else {
    const c = await navigator.credentials.create({publicKey:{challenge:unb64(o.challenge),rp:{id:o.rpId,name:"PrismOS"},
      user:{id:unb64(o.userId),name:o.userName,displayName:o.userName},pubKeyCredParams:[{type:"public-key",alg:-7}],
      authenticatorSelection:{residentKey:"required",userVerification:"preferred"},extensions:{prf:{}},attestation:"none",timeout:120000}});
    $("message").textContent = await (await post("/passkey/register",[$("label").value,b64(c.response.clientDataJSON),b64(c.response.attestationObject),purpose === "enroll" ? invite : ""].join("\n"))).text();
    if (c.getClientExtensionResults().prf?.enabled) {
      try { await slot(c.rawId); } catch(e) { $("message").textContent += "\n" + e.message; }
    }
  }
  await refresh(true);
}
for (const [id, action] of Object.entries({login:()=>ceremony("login"),enroll:()=>ceremony("enroll"),add:()=>ceremony("register"),slot:()=>slot(),logout:async()=>{await post("/logout"); await refresh();}})) {
  $(id).onclick = async () => { $(id).disabled = true; try { await action(); } catch(e) { $("message").textContent = e.message; } finally { $(id).disabled = false; } };
}
const invite = new URLSearchParams(location.hash.slice(1)).get("invite");
if (invite) { $("invite").value = invite; history.replaceState(null,"",location.pathname+location.search); }
refresh().catch(e => { $("message").textContent = e.message; });
