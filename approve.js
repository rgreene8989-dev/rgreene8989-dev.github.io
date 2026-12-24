// FORGE-OPS-001 (corrective 2): the owner's approval page (static; GitHub Pages; no server, no storage, no network
// calls of its own). It shows the EXACT transaction text it received in the link's #fragment (never sent to any
// server) and asks the passkey to sign THAT text: the WebAuthn challenge is SHA-256 of the displayed text, computed
// here. Its answer leaves only when the owner submits the prefilled GitHub issue in the private Forge repository.
// The page's bytes are pinned: index.html carries this script's SRI hash, and the Mac agent checks the published page
// against the reviewed digests before it sends the owner any link.
//
// Passkey: DISCOVERABLE (resident) credential, so no credential id is configured here and allowCredentials is empty
// (Rowan 8038505285: an empty configured id produced an empty allowCredentials list). The Mac and the custody helper
// verify the returned credential id EXACTLY against the enrolled pin, and the signature under its public key.
// Residual (disclosed): the page's bytes are checked by the agent when it sends a link, not at the moment the owner
// opens it; a change in between is caught only by what the owner reads, and by the Mac's own verification of the text.
export const CONFIG = { rpId: "rgreene8989-dev.github.io", origin: "https://rgreene8989-dev.github.io", returnRepo: "rgreene8989-dev/nexus-forge" };
const PURPOSES = ["release", "reconcile", "maintenance", "enrollment", "teardown"];
const ITEM = "(scan|read|manager|deploy-rehearsal|deploy-production|teardown-rehearsal)";
const OP = new RegExp(`^(run|sweep|(rotate|promote|discard):${ITEM}|template:${ITEM}:[0-9a-f]{64}|bind:(rehearsal|production):[0-9a-f]{32}|retire:teardown-rehearsal|rekey:github:[0-9a-f]{64}|revoke:[0-9a-f]{32})$`);
const HEX = (n) => new RegExp(`^[0-9a-f]{${n}}$`), TARGET = /^(rehearsal|production|account)$/;
// the machine fields: the SAME rules as deploy-repo/production/passkey.mjs fieldsOf (tested for equivalence)
export function fieldsOfText(text) {
  const f = {}, lines = text.split("\n"); if (lines[0] !== "nexus-approval/3" || lines.at(-1) !== "") return null;
  for (const l of lines.slice(1, -1)) { const m = l.match(/^(purpose|target|envelope|nonce|seq|expires|runner|tree|ops): (.*)$/); if (m) { if (m[1] in f) return null; f[m[1]] = m[2]; } if (/[^\x20-\x7e]/.test(l)) return null; }
  if ("tree" in f && !HEX(64).test(f.tree)) return null;
  if (!HEX(64).test(f.envelope ?? "") || !HEX(32).test(f.nonce ?? "") || !HEX(40).test(f.runner ?? "") || !TARGET.test(f.target ?? "")) return null;
  if (!PURPOSES.includes(f.purpose) || !/^[0-9]{1,15}$/.test(f.seq ?? "") || !/^[0-9]{1,15}$/.test(f.expires ?? "") || !String(f.ops ?? "").split(",").every((o) => OP.test(o))) return null;
  return ["purpose", "target", "envelope", "nonce", "seq", "expires", "runner", "ops"].every((k) => k in f) ? f : null;
}
const MAX = 4096;
export function b64uDecode(s) { if (!/^[A-Za-z0-9_-]*$/.test(s)) return null; const b = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")); return Uint8Array.from(b, (c) => c.charCodeAt(0)); }
export function b64uEncode(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
// parse and validate the transaction from the fragment; returns {text, nonce, expires} or {error}
export function parseFragment(hash, nowS = Math.floor(Date.now() / 1000)) {
  const m = /^#t=([A-Za-z0-9_-]{1,6000})$/.exec(hash || ""); if (!m) return { error: "This link is not a Forge approval request." };
  const bytes = b64uDecode(m[1]); if (!bytes || bytes.length > MAX) return { error: "Malformed request." };
  const text = String.fromCharCode(...bytes);
  if (!/^nexus-approval\/3\n[\x20-\x7e\n]*\n$/.test(text)) return { error: "Malformed request." };
  const f = fieldsOfText(text); if (!f) return { error: "Malformed request: a field is missing, duplicated or invalid. Do not approve." };
  const nonce = f.nonce, expires = Number(f.expires);
  if (!Number.isSafeInteger(expires)) return { error: "Malformed request." };
  if (expires <= nowS) return { error: "This approval request has expired. Nothing was approved." };
  if (expires - nowS > 1800) return { error: "This request claims a validity over 30 minutes: refused." };
  return { text, nonce, expires };
}
// the canonical pin fingerprint (identical to passkey.mjs pinFingerprint and the helper's `fingerprint`)
export async function fingerprintOf(line) { const l = String(line).replace(/[\r\n]+$/, ""); return [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(l)))].map((x) => x.toString(16).padStart(2, "0")).join("").slice(0, 16); }
export async function challengeOf(text) { return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))); }
export function answerBody(nonce, cred) {
  return [`FORGE-APPROVAL ${nonce}`, `credential ${b64uEncode(cred.rawId)}`, `authdata ${b64uEncode(cred.response.authenticatorData)}`,
    `clientdata ${b64uEncode(cred.response.clientDataJSON)}`, `signature ${b64uEncode(cred.response.signature)}`].join("\n");
}
export function returnUrl(nonce, body, repo = CONFIG.returnRepo) {
  return `https://github.com/${repo}/issues/new?title=${encodeURIComponent("FORGE-APPROVAL " + nonce)}&body=${encodeURIComponent(body)}`;
}
// discoverable credential: no allowCredentials at all; the Mac checks the returned id against the enrolled pin
export const getOptions = (challenge) => ({ challenge, rpId: CONFIG.rpId, userVerification: "required", timeout: 120000, allowCredentials: [] });
export const createOptions = (challenge, userId) => ({ rp: { id: CONFIG.rpId, name: "Nexus approvals" }, user: { id: userId, name: "nexus-owner", displayName: "Nexus owner" },
  challenge, pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" }, attestation: "none" });
async function approve(t, out) {
  const cred = await navigator.credentials.get({ publicKey: getOptions(await challengeOf(t.text)) });
  out.textContent = "Signed. Submit the GitHub issue that opens next to deliver it.";
  location.assign(returnUrl(t.nonce, answerBody(t.nonce, cred)));
}
async function enroll(out) {
  const c = await navigator.credentials.create({ publicKey: createOptions(crypto.getRandomValues(new Uint8Array(32)), crypto.getRandomValues(new Uint8Array(16))) });
  const spki = new Uint8Array(c.response.getPublicKey()), raw = spki.slice(spki.length - 65), hex = (a) => [...new Uint8Array(a)].map((x) => x.toString(16).padStart(2, "0")).join("");
  const line = `${CONFIG.rpId} https://${CONFIG.rpId} ${b64uEncode(c.rawId)} ${hex(raw)}`;
  out.textContent = line + "\n\nFingerprint: " + (await fingerprintOf(line));
}
if (typeof document !== "undefined") {
  const box = document.getElementById("tx"), btn = document.getElementById("ok"), out = document.getElementById("msg");
  const hash = location.hash;
  // privacy: the transaction leaves the address bar and session history at once (it never reaches any server)
  if (hash) history.replaceState(null, "", location.pathname);
  if (location.origin !== CONFIG.origin) { out.textContent = "This page is not at its reviewed origin. Do not approve."; throw new Error("origin"); }
  if (hash === "#enroll") { btn.textContent = "Create the Nexus approval passkey"; btn.hidden = false; btn.onclick = () => enroll(out).catch((e) => { out.textContent = "Not created: " + e.name; }); }
  else {
    const t = parseFragment(hash);
    if (t.error) out.textContent = t.error;
    else { box.textContent = t.text; btn.hidden = false; btn.onclick = () => { btn.disabled = true; approve(t, out).catch((e) => { out.textContent = "Not approved: " + e.name; btn.disabled = false; }); }; }
  }
}
