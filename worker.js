const SERVICE_NAME = "receipt-lens";
const SERVICE_VERSION = "0.1.0";
const ED25519_SPKI_PREFIX_HEX = "302a300506032b6570032100";

export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age": "86400",
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

/**
 * Recursively sort object keys lexicographically (UTF-16 code unit order)
 * and serialize to compact canonical JSON.
 */
export function canonicalJson(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value !== "object") return "null";

  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === "function" || typeof item === "symbol"
        ? "null"
        : canonicalJson(item)
    );
    return `[${items.join(",")}]`;
  }

  const keys = Object.keys(value)
    .filter((key) => {
      const prop = value[key];
      return prop !== undefined && typeof prop !== "function" && typeof prop !== "symbol";
    })
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const pairs = keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  return `{${pairs.join(",")}}`;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function decodeBase64(input) {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  if (!trimmed) return null;

  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) return null;
  if (normalized.includes("=") && normalized.length % 4 !== 0) return null;
  if (normalized.length % 4 === 1) return null;

  const padded =
    normalized.length % 4 === 0
      ? normalized
      : normalized + "=".repeat(4 - (normalized.length % 4));

  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(hashBuffer));
}

export function parseEd25519PublicKeyBytes(pubBytes) {
  if (!(pubBytes instanceof Uint8Array)) {
    return { error: "Public key must be a byte array" };
  }
  if (pubBytes.byteLength === 32) {
    return { format: "raw", rawBytes: pubBytes, importBytes: pubBytes };
  }
  if (pubBytes.byteLength === 44) {
    const prefixHex = bytesToHex(pubBytes.slice(0, 12));
    if (prefixHex === ED25519_SPKI_PREFIX_HEX) {
      return { format: "spki", rawBytes: pubBytes.slice(12), importBytes: pubBytes };
    }
  }
  return {
    error: "public_key_b64 must decode to a 32-byte raw Ed25519 key (or 44-byte SPKI key)",
  };
}

export async function verifyEd25519({ payload, signature_b64, public_key_b64, mode }) {
  if (payload === undefined) {
    return { status: 400, body: { ok: false, valid: false, error: "Missing required field: payload" } };
  }
  if (typeof signature_b64 !== "string" || !signature_b64.trim()) {
    return {
      status: 400,
      body: { ok: false, valid: false, error: "Missing or invalid required field: signature_b64" },
    };
  }
  if (typeof public_key_b64 !== "string" || !public_key_b64.trim()) {
    return {
      status: 400,
      body: { ok: false, valid: false, error: "Missing or invalid required field: public_key_b64" },
    };
  }

  const sigBytes = decodeBase64(signature_b64);
  if (!sigBytes) {
    return {
      status: 400,
      body: { ok: false, valid: false, error: "Invalid base64 encoding in signature_b64" },
    };
  }
  if (sigBytes.byteLength !== 64) {
    return {
      status: 400,
      body: {
        ok: false,
        valid: false,
        error: `signature_b64 must decode to 64 bytes (got ${sigBytes.byteLength})`,
      },
    };
  }

  const pubBytes = decodeBase64(public_key_b64);
  if (!pubBytes) {
    return {
      status: 400,
      body: { ok: false, valid: false, error: "Invalid base64 encoding in public_key_b64" },
    };
  }

  const parsedKey = parseEd25519PublicKeyBytes(pubBytes);
  if (parsedKey.error) {
    return {
      status: 400,
      body: { ok: false, valid: false, error: parsedKey.error },
    };
  }

  let effectiveMode = "canonical-json";
  let canonical;
  if (mode === "raw") {
    if (typeof payload !== "string") {
      return {
        status: 400,
        body: { ok: false, valid: false, error: "Raw verification mode requires a string payload" },
      };
    }
    effectiveMode = "raw";
    canonical = payload;
  } else if (mode === undefined || mode === "canonical-json") {
    canonical = canonicalJson(payload);
  } else {
    return {
      status: 400,
      body: {
        ok: false,
        valid: false,
        error: "Unsupported mode; expected 'canonical-json' or 'raw'",
      },
    };
  }

  const messageBytes = new TextEncoder().encode(canonical);
  const digestHex = await sha256Hex(messageBytes);

  try {
    const cryptoKey = await crypto.subtle.importKey(
      parsedKey.format,
      parsedKey.importBytes,
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const valid = await crypto.subtle.verify("Ed25519", cryptoKey, sigBytes, messageBytes);
    return {
      status: 200,
      body: {
        ok: true,
        valid: Boolean(valid),
        algorithm: "Ed25519",
        mode: effectiveMode,
        canonical_json: canonical,
        sha256_hex: digestHex,
        byte_length: messageBytes.byteLength,
        key_format: parsedKey.format,
        public_key_hex: bytesToHex(parsedKey.rawBytes),
      },
    };
  } catch (err) {
    return {
      status: 400,
      body: {
        ok: false,
        valid: false,
        error: err instanceof Error ? err.message : "Ed25519 verification failed",
      },
    };
  }
}

async function readJsonBody(request) {
  let rawText;
  try {
    rawText = await request.text();
  } catch {
    return { error: "Failed to read request body" };
  }
  if (!rawText || !rawText.trim()) {
    return { error: "Empty request body; expected JSON" };
  }
  try {
    return { data: JSON.parse(rawText) };
  } catch {
    return { error: "Malformed JSON in request body" };
  }
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    let pathname;
    try {
      pathname = new URL(request.url).pathname;
    } catch {
      return jsonResponse({ ok: false, error: "Invalid request URL" }, 400);
    }

    if (pathname === "/health") {
      if (request.method !== "GET") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }
      return jsonResponse({
        ok: true,
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
      });
    }

    if (pathname === "/api/canonicalize") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }
      const parsed = await readJsonBody(request);
      if (parsed.error) {
        return jsonResponse({ ok: false, error: parsed.error }, 400);
      }
      const canonical = canonicalJson(parsed.data);
      const bytes = new TextEncoder().encode(canonical);
      const digestHex = await sha256Hex(bytes);
      return jsonResponse({
        ok: true,
        canonical_json: canonical,
        sha256_hex: digestHex,
        byte_length: bytes.byteLength,
      });
    }

    if (pathname === "/api/verify-ed25519") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, valid: false, error: "Method not allowed" }, 405);
      }
      const parsed = await readJsonBody(request);
      if (parsed.error) {
        return jsonResponse({ ok: false, valid: false, error: parsed.error }, 400);
      }
      if (!parsed.data || typeof parsed.data !== "object" || Array.isArray(parsed.data)) {
        return jsonResponse(
          {
            ok: false,
            valid: false,
            error: "Request body must be a JSON object with payload, signature_b64, public_key_b64",
          },
          400
        );
      }

      const result = await verifyEd25519(parsed.data);
      return jsonResponse(result.body, result.status);
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  },
};
