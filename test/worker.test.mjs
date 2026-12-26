import test from "node:test";
import assert from "node:assert/strict";
import worker from "../worker.js";

test("GET /health returns ok", async () => {
  const req = new Request("https://example.com/health");
  const res = await worker.fetch(req);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.service, "receipt-lens");
});

test("POST /api/canonicalize sorts keys recursively and returns sha256", async () => {
  const req = new Request("https://example.com/api/canonicalize", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ b: 2, a: { d: 4, c: 3 } }),
  });
  const res = await worker.fetch(req);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.canonical_json, '{"a":{"c":3,"d":4},"b":2}');
  assert.match(body.sha256_hex, /^[0-9a-f]{64}$/);
});

test("POST /api/verify-ed25519 verifies valid signature and rejects tampered payload", async () => {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pubB64 = Buffer.from(pubRaw).toString("base64");

  const payload = { z: 1, a: "hello" };
  const canonical = '{"a":"hello","z":1}';
  const sig = await crypto.subtle.sign("Ed25519", kp.privateKey, new TextEncoder().encode(canonical));
  const sigB64 = Buffer.from(sig).toString("base64");

  const okRes = await worker.fetch(new Request("https://example.com/api/verify-ed25519", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload, signature_b64: sigB64, public_key_b64: pubB64 }),
  }));
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.valid, true);

  const badRes = await worker.fetch(new Request("https://example.com/api/verify-ed25519", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload: { z: 2, a: "hello" }, signature_b64: sigB64, public_key_b64: pubB64 }),
  }));
  assert.equal(badRes.status, 200);
  const badBody = await badRes.json();
  assert.equal(badBody.valid, false);
});
