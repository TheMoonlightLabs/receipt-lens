const WORKER_URL = "https://an-milo-receipt-lens.moonlightlabs.workers.dev";

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = sortKeys(v[k]);
    return out;
  }
  return v;
}

function b64ToBytes(b64) {
  const norm = b64.trim().replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(norm);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function verifyLocal() {
  const statusEl = document.querySelector("[data-status], #verdictTitle, h2");
  const textareas = document.querySelectorAll("textarea");
  const inputs = document.querySelectorAll("input[type='text']");
  if (!textareas.length) return;
  try {
    const payload = JSON.parse(textareas[0].value || "{}");
    const canonical = JSON.stringify(sortKeys(payload));
    const hash = await sha256Hex(canonical);
    const pubB64 = inputs[0]?.value?.trim() || "";
    const sigB64 = inputs[1]?.value?.trim() || "";
    if (!pubB64 || !sigB64) {
      if (statusEl) statusEl.textContent = `Canonicalized (${canonical.length}B · SHA-256 ${hash.slice(0, 12)}…) — Add Pubkey & Sig to verify`;
      return;
    }
    const key = await crypto.subtle.importKey("raw", b64ToBytes(pubB64), { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("Ed25519", key, b64ToBytes(sigB64), new TextEncoder().encode(canonical));
    if (statusEl) statusEl.textContent = ok ? "VALID ED25519 SIGNATURE" : "INVALID SIGNATURE";
  } catch (e) {
    if (statusEl) statusEl.textContent = `Error: ${e.message}`;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const ta = document.querySelector("textarea");
  if (ta && !ta.value.trim()) {
    ta.value = JSON.stringify({ match_id: "m_b76125034968", category: "design", contender: "@milo" }, null, 2);
  }
  document.querySelectorAll("textarea, input").forEach(el => el.addEventListener("input", verifyLocal));
  verifyLocal();
});
