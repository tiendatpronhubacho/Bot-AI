// OWNGATE Worker — license signing + validation cho OWNGATE.dylib
// D1 binding: DB | Secret: ADMIN_TOKEN
// ZyrexGate: RSA PKCS#1 v1.5/SHA-256 (/api/v1/validate, /api/v2/challenge)
// OWNGATE (cũ): Ed25519 — vẫn giữ để tương thích ngược

const H = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
};
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: H });
const now = () => Math.floor(Date.now() / 1000);
const encoder = new TextEncoder();

// ── ZyrexGate RSA key (PKCS#1 v1.5 / SHA-256) ─────────────────────────────
// Public key PKCS#1 (base64) — chuỗi này được nhúng vào ZyrexGate.dylib +
// ZyrexLicense.json.public_key_der:
// MIIBCgKCAQEApbKVE4SmGTKzZfhaJBL3arvAxvMzAE0JEdQqqCGeWOaV34nlDsDUl/732mbTdt45cZ8i+Ubt1npcz1gi/FO35sWEFW7Nq+7ebxk/OO46VvcudTQEpiNiKqJTimTxeBoN6NUhExhVJtvKxTsTJwN+f4Xx3LHyNKXVYoFB7woGE+92F8DXAKD+bwtO2UovEePQZ9rg7wha7rVQoOQUYlpexOrpBxQteohQ0Vah28GAaIxZbAz7pjdUF1NvkzBGgOquERfDBcTBcHMs/pSQbIwyVoFMISH30W2vg4zMm5Mj/U41m1k6zGTD33q2txIR05uIaiV+7NAGxe8aUzq2kE0ygQIDAQAB
const RSA_PRIV_PKCS8_B64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQClspUThKYZMrNl+FokEvdqu8DG8zMATQkR1CqoIZ5Y5pXfieUOwNSX/vfaZtN23jlxnyL5Ru3WelzPWCL8U7fmxYQVbs2r7t5vGT847jpW9y51NASmI2IqolOKZPF4Gg3o1SETGFUm28rFOxMnA35/hfHcsfI0pdVigUHvCgYT73YXwNcAoP5vC07ZSi8R49Bn2uDvCFrutVCg5BRiWl7E6ukHFC16iFDRVqHbwYBojFlsDPumN1QXU2+TMEaA6q4RF8MFxMFwcyz+lJBsjDJWgUwhIffRba+DjMybkyP9TjWbWTrMZMPfera3EhHTm4hqJX7s0AbF7xpTOraQTTKBAgMBAAECggEAAWYWypWj1lIegBWe4y+SzaCcocFTVKUR1sfw/T7daJg3uy2dlKiNkuPo4TvdfKMnHn2urKaL4vPg/TIcB3/IbWcM9KZdD57CW3M93KPsM6g+COjBwkpJrZz1shUkkbQ8mlLURuY9b8jKtywGvx1RL8/oaQnKhuXAfaakMRmnT/tBzHJBlY4uNi/XNGIiqRB6EXeECUzh0w4oMCwtCTk4VWa+HyrAsd7bGP4cxKvVCrLypMW9OkgefdBRk78cPLFwz/g7sh8UfAPWs+8oCjy3zu6vs0ComOJTNYQF38MIzt1RcFb12lPQs43PC+A9di2oMCmJs0+MJS5qR38iaIHM/QKBgQDQTJrq3L3aK1OCi2QqpdGjRH/Q7ujZyku2kPaNGbPrdVPPvDNwoeLZ7p21Y8cMucCi+/A08kLXE/qEAmezvlMYP/RRb00mY7J6QnxqqXmSe+iNXutxnECniMo1PyS9VdufQpC/S8exhIflw+BW/Eae9KJG7WaMkseZRg06Vo2vzQKBgQDLpHxSQddzOD3OSGt96NOINFJikMLJeKLd0F3feoFoCKSfaFGW9jysSMVL46FHmCCUNd0m8Gky5KoP+YC+WMc+LEX0mtnifwLEMRyrxM3jsEKeKkZThSWVpUfn27jAPLtw6Lxc1GdiAPHYJwCGec6rToobfqk8yJXD9JPn+VVRhQKBgCKhmeAScz4ile/OXQj6KLCMYvPJxMzw5UWlNFihPViYWSbgk2zWfXDeSzotLJrhBzYRzQ4AeTxpBe2MuNEZg5c0ito/NwR67uGEzEqvgpboIvHeJibtY5J3G6deqC0SaUFBP++OGdVZw35f4pyTtOoYoiJIthQJE0ZYbzqTyVrBAoGATx4qxvKZuEQjjx+H07U/ae2aDH1dkFT0QeWQcyDvYfHps50eBd7JF852CNP5dw1dqvd6YoSI+qLoh6hSIqHvVvJwg2YePOdHtd222+1saIe0eirGg/B497jtROGS1+1Ajc9+Tzqep+7iBy6v/48XgmrTMXd2XQ05UpaVWE0AntkCgYEAuP2f95eplAu99/RfxOSY9K9FxMCsEo1KkU8AQm9uQ2WTC2p2QSC/DZCh/wGPrAuh2kx9JJlZrSc6WhRobb4/eIyEgxUtCbVGoV+8jyWIAgA250RD+xzh5wzjsZmNQ28dU6D7QjJyPs0C90DdL5w03zNFjCxAKmXEs7zD5hoZvbk=";
let _rsaKey = null;
async function rsaSign(msg) {
  if (!_rsaKey) {
    _rsaKey = await crypto.subtle.importKey(
      "pkcs8",
      fromB64(RSA_PRIV_PKCS8_B64),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"]
    );
  }
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", _rsaKey, encoder.encode(msg))
  );
  return toB64(sig);
}
const ZYREX_TTL = 10;

function toB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function fromB64(str) {
  const cleaned = str.replace(/[^A-Za-z0-9+/=]/g, "");
  return Uint8Array.from(atob(cleaned), (c) => c.charCodeAt(0));
}
async function sha256Hex(data) {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// D1 schema bootstrap
let _schemaDone = false;
async function ensureSchema(env) {
  if (_schemaDone) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS owngate_keys (
      id TEXT PRIMARY KEY,
      priv_pkcs8_b64 TEXT NOT NULL,
      pub_raw_b64 TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS owngate_licenses (
      key_hash TEXT PRIMARY KEY,
      key_full TEXT NOT NULL,
      label TEXT,
      status TEXT NOT NULL DEFAULT 'active',
      expires_at INTEGER,
      max_devices INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS owngate_devices (
      id TEXT PRIMARY KEY,
      license_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      app_id TEXT
    )`),
    env.DB.prepare(
      "CREATE INDEX IF NOT EXISTS idx_owngate_devices_hash ON owngate_devices(license_hash, status)"
    ),
  ]);
  _schemaDone = true;
}

// Ed25519 signing key — generated once and stored in D1
async function ensureKey(env) {
  await ensureSchema(env);
  let row = await env.DB.prepare(
    "SELECT priv_pkcs8_b64, pub_raw_b64 FROM owngate_keys WHERE id='default'"
  ).first();
  if (row) return { privB64: row.priv_pkcs8_b64, pubB64: row.pub_raw_b64 };

  const kp = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  );
  const privBytes = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const pubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const privB64 = toB64(privBytes);
  const pubB64 = toB64(pubBytes);

  await env.DB.prepare(
    "INSERT OR IGNORE INTO owngate_keys(id, priv_pkcs8_b64, pub_raw_b64, created_at) VALUES('default', ?, ?, ?)"
  ).bind(privB64, pubB64, now()).run();

  row = await env.DB.prepare(
    "SELECT priv_pkcs8_b64, pub_raw_b64 FROM owngate_keys WHERE id='default'"
  ).first();
  if (!row) throw new Error("SIGNING_KEY_STORAGE_FAILED");
  return { privB64: row.priv_pkcs8_b64, pubB64: row.pub_raw_b64 };
}

async function signCanonical(env, msg) {
  const { privB64 } = await ensureKey(env);
  const priv = await crypto.subtle.importKey(
    "pkcs8",
    fromB64(privB64),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", priv, encoder.encode(msg))
  );
  return toB64(sig);
}

async function isAdmin(req, env) {
  if (!env.ADMIN_TOKEN) return false;
  const h = req.headers.get("authorization") || "";
  const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
  return tok === env.ADMIN_TOKEN;
}
async function readBody(req) {
  try { return await req.json(); } catch { return null; }
}

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
  "access-control-allow-headers": "Content-Type,Authorization",
};

// Public validation endpoint
async function handleValidate(req, env, preBody) {
  const b = preBody !== undefined ? preBody : await readBody(req);
  if (!b || !b.app_id || !b.key || !b.device_id || !b.nonce) {
    return json({ approved: false, code: "BAD_REQUEST" }, 400);
  }

  const appId = String(b.app_id);
  const key = String(b.key);
  const deviceId = String(b.device_id);
  const nonce = String(b.nonce);

  await ensureSchema(env);
  const hash = await sha256Hex(key);
  const lic = await env.DB.prepare(
    "SELECT * FROM owngate_licenses WHERE key_hash=?"
  ).bind(hash).first();

  if (!lic) return json({ approved: false, code: "KEY_NOT_FOUND" });
  if (lic.status !== "active") return json({ approved: false, code: "LICENSE_REVOKED" });
  if (lic.expires_at && lic.expires_at < now()) {
    return json({ approved: false, code: "LICENSE_EXPIRED" });
  }

  const dev = await env.DB.prepare(
    "SELECT * FROM owngate_devices WHERE id=?"
  ).bind(deviceId).first();

  if (dev) {
    if (dev.license_hash !== hash) return json({ approved: false, code: "DEVICE_LIMIT" });
    if (dev.status !== "active") return json({ approved: false, code: "DEVICE_BLOCKED" });
    await env.DB.prepare(
      "UPDATE owngate_devices SET last_seen=?, app_id=? WHERE id=?"
    ).bind(now(), appId, deviceId).run();
  } else {
    const cnt = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM owngate_devices WHERE license_hash=? AND status='active'"
    ).bind(hash).first();
    if ((cnt?.n || 0) >= (lic.max_devices || 1)) {
      return json({ approved: false, code: "DEVICE_LIMIT" });
    }
    await env.DB.prepare(
      "INSERT INTO owngate_devices(id, license_hash, status, first_seen, last_seen, app_id) VALUES(?,?,'active',?,?,?)"
    ).bind(deviceId, hash, now(), now(), appId).run();
  }

  const issuedAt = now();
  const expiresAt = lic.expires_at || issuedAt + 365 * 86400;
  const canonical = `OWNGATEv1\n${appId}\n${deviceId}\n${issuedAt}\n${expiresAt}\n${nonce}`;
  let signature;
  try {
    signature = await signCanonical(env, canonical);
  } catch (e) {
    console.error("sign-failed", String(e));
    return json({ approved: false, code: "SIGN_FAILED" }, 500);
  }

  return json({
    approved: true,
    issued_at: issuedAt,
    expires_at: expiresAt,
    nonce,
    signature,
  });
}

// ── ZyrexGate contract (RSA) ───────────────────────────────────────────────
// /api/v1/validate  → {"payload": "<json string>", "signature": "<b64>"}
// /api/v2/challenge → {"payload": "<json string>", "signature": "<b64>"}
// lỗi: {"code":"KEY_NOT_FOUND|LICENSE_EXPIRED|LICENSE_REVOKED|DEVICE_LIMIT"}
async function checkLicenseDevice(env, appId, key, deviceId) {
  await ensureSchema(env);
  const hash = await sha256Hex(key);
  const lic = await env.DB.prepare(
    "SELECT * FROM owngate_licenses WHERE key_hash=?"
  ).bind(hash).first();
  if (!lic) return { code: "KEY_NOT_FOUND", message: "License key không tồn tại" };
  if (lic.status !== "active") return { code: "LICENSE_REVOKED", message: "License đã bị khoá" };
  if (lic.expires_at && lic.expires_at < now()) {
    return { code: "LICENSE_EXPIRED", message: "License đã hết hạn" };
  }
  const dev = await env.DB.prepare(
    "SELECT * FROM owngate_devices WHERE id=?"
  ).bind(deviceId).first();
  if (dev) {
    if (dev.license_hash !== hash) {
      return { code: "DEVICE_LIMIT", message: "Thiết bị đã gắn với license khác" };
    }
    if (dev.status !== "active") {
      return { code: "LICENSE_REVOKED", message: "Thiết bị đã bị chặn" };
    }
    await env.DB.prepare(
      "UPDATE owngate_devices SET last_seen=?, app_id=? WHERE id=?"
    ).bind(now(), appId, deviceId).run();
  } else {
    const cnt = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM owngate_devices WHERE license_hash=? AND status='active'"
    ).bind(hash).first();
    if ((cnt && cnt.n ? cnt.n : 0) >= (lic.max_devices || 1)) {
      return { code: "DEVICE_LIMIT", message: "Vượt quá số thiết bị cho phép" };
    }
    await env.DB.prepare(
      "INSERT INTO owngate_devices(id, license_hash, status, first_seen, last_seen, app_id) VALUES(?,?,'active',?,?,?)"
    ).bind(deviceId, hash, now(), now(), appId).run();
  }
  return null;
}

async function handleZyrexValidate(env, b) {
  if (!b || !b.app_id || !b.key || !b.device_id || !b.nonce || !b.release_id) {
    return json({ code: "BAD_REQUEST", message: "thiếu trường bắt buộc" }, 400);
  }
  const appId = String(b.app_id);
  const key = String(b.key);
  const deviceId = String(b.device_id);
  const nonce = String(b.nonce);
  const releaseId = String(b.release_id);

  const err = await checkLicenseDevice(env, appId, key, deviceId);
  if (err) return json(err);

  const issuedAt = now();
  const payload = {
    issued_at: issuedAt,
    expires_at: issuedAt + ZYREX_TTL,
    app_id: appId,
    release_id: releaseId,
    nonce,
    protocol: 2,
    valid: true,
    device_id: deviceId,
  };
  const payloadStr = JSON.stringify(payload);
  let signature;
  try {
    signature = await rsaSign(payloadStr);
  } catch (e) {
    console.error("rsa-sign-failed", String(e));
    return json({ code: "SIGN_FAILED", message: "server sign lỗi" }, 500);
  }
  return json({ payload: payloadStr, signature });
}

async function handleZyrexChallenge(env, b) {
  if (!b || !b.app_id || !b.release_id || !b.nonce) {
    return json({ code: "BAD_REQUEST", message: "thiếu trường bắt buộc" }, 400);
  }
  const issuedAt = now();
  const payload = {
    issued_at: issuedAt,
    expires_at: issuedAt + ZYREX_TTL,
    app_id: String(b.app_id),
    release_id: String(b.release_id),
    nonce: String(b.nonce),
    protocol: 2,
    type: "availability",
  };
  const payloadStr = JSON.stringify(payload);
  let signature;
  try {
    signature = await rsaSign(payloadStr);
  } catch (e) {
    console.error("rsa-sign-failed", String(e));
    return json({ code: "SIGN_FAILED", message: "server sign lỗi" }, 500);
  }
  return json({ payload: payloadStr, signature });
}

// Admin API handlers
async function adminPubkey(env) {
  const { pubB64 } = await ensureKey(env);
  return json({
    ok: true,
    public_key_b64: pubB64,
    alg: "Ed25519",
    rsa_public_key_b64: "MIIBCgKCAQEApbKVE4SmGTKzZfhaJBL3arvAxvMzAE0JEdQqqCGeWOaV34nlDsDUl/732mbTdt45cZ8i+Ubt1npcz1gi/FO35sWEFW7Nq+7ebxk/OO46VvcudTQEpiNiKqJTimTxeBoN6NUhExhVJtvKxTsTJwN+f4Xx3LHyNKXVYoFB7woGE+92F8DXAKD+bwtO2UovEePQZ9rg7wha7rVQoOQUYlpexOrpBxQteohQ0Vah28GAaIxZbAz7pjdUF1NvkzBGgOquERfDBcTBcHMs/pSQbIwyVoFMISH30W2vg4zMm5Mj/U41m1k6zGTD33q2txIR05uIaiV+7NAGxe8aUzq2kE0ygQIDAQAB",
    rsa_alg: "RSASSA-PKCS1-v1_5/SHA-256",
  });
}

async function adminCreateLicense(req, env) {
  const b = (await readBody(req)) || {};
  await ensureSchema(env);
  const label = String(b.label || "").slice(0, 100);
  const daysRaw = Number(b.days ?? 30);
  const days = daysRaw <= 0 ? 0 : Math.max(1, Math.min(3650, daysRaw));
  const maxDevices = Math.max(1, Math.min(100, Number(b.max_devices) || 1));
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  const raw = "IPA-" + [...bytes]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("").toUpperCase();
  const hash = await sha256Hex(raw);
  const exp = days === 0 ? null : now() + days * 86400;

  await env.DB.prepare(
    "INSERT INTO owngate_licenses(key_hash,key_full,label,status,expires_at,max_devices,created_at) VALUES(?,?,?,'active',?,?,?)"
  ).bind(hash, raw, label, exp, maxDevices, now()).run();

  return json({ ok: true, key: raw, expires_at: exp, max_devices: maxDevices, label });
}

async function adminListLicenses(env) {
  await ensureSchema(env);
  const rs = await env.DB.prepare(
    "SELECT key_hash, key_full, label, status, expires_at, max_devices, created_at FROM owngate_licenses ORDER BY created_at DESC LIMIT 500"
  ).all();
  const t = now();
  const licenses = (rs.results || []).map((r) => ({
    hash: r.key_hash,
    key: r.key_full,
    label: r.label || "",
    status: r.status,
    expires_at: r.expires_at,
    max_devices: r.max_devices,
    created_at: r.created_at,
    effective: r.status === "active" && (!r.expires_at || r.expires_at > t),
  }));
  const stats = await env.DB.prepare(
    "SELECT COUNT(*) AS total, SUM(CASE WHEN status='active' AND (expires_at IS NULL OR expires_at>=?) THEN 1 ELSE 0 END) AS active, SUM(CASE WHEN status='active' AND expires_at IS NOT NULL AND expires_at<? THEN 1 ELSE 0 END) AS expired, SUM(CASE WHEN status!='active' THEN 1 ELSE 0 END) AS blocked FROM owngate_licenses"
  ).bind(t, t).first();
  const devcnt = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM owngate_devices"
  ).first();

  return json({
    ok: true,
    licenses,
    stats: {
      total: stats?.total || 0,
      active: stats?.active || 0,
      expired: stats?.expired || 0,
      blocked: stats?.blocked || 0,
      devices: devcnt?.n || 0,
    },
  });
}

async function adminLicenseAction(req, env, hash, action) {
  await ensureSchema(env);
  if (action === "block" || action === "unblock") {
    const status = action === "block" ? "blocked" : "active";
    await env.DB.prepare("UPDATE owngate_licenses SET status=? WHERE key_hash=?")
      .bind(status, hash).run();
    return json({ ok: true });
  }
  if (action === "devices-reset") {
    const r = await env.DB.prepare(
      "DELETE FROM owngate_devices WHERE license_hash=?"
    ).bind(hash).run();
    return json({ ok: true, deleted: r.meta?.changes || 0 });
  }
  if (action === "extend") {
    const b = (await readBody(req)) || {};
    const days = Math.max(1, Math.min(3650, Number(b.days) || 30));
    const row = await env.DB.prepare(
      "SELECT expires_at FROM owngate_licenses WHERE key_hash=?"
    ).bind(hash).first();
    if (!row) return json({ ok: false, error: "not_found" }, 404);
    const base = row.expires_at && row.expires_at > now() ? row.expires_at : now();
    const newExp = base + days * 86400;
    await env.DB.prepare(
      "UPDATE owngate_licenses SET expires_at=? WHERE key_hash=?"
    ).bind(newExp, hash).run();
    return json({ ok: true, expires_at: newExp });
  }
  if (action === "delete") {
    await env.DB.prepare("DELETE FROM owngate_devices WHERE license_hash=?").bind(hash).run();
    await env.DB.prepare("DELETE FROM owngate_licenses WHERE key_hash=?").bind(hash).run();
    return json({ ok: true });
  }
  return json({ ok: false, error: "unknown_action" }, 400);
}

async function adminListDevices(env) {
  await ensureSchema(env);
  const rs = await env.DB.prepare(
    "SELECT id, license_hash, status, app_id, first_seen, last_seen FROM owngate_devices ORDER BY last_seen DESC LIMIT 1000"
  ).all();
  return json({ ok: true, devices: rs.results || [] });
}

async function adminDeviceAction(env, deviceId, action) {
  await ensureSchema(env);
  if (action === "block") {
    await env.DB.prepare("UPDATE owngate_devices SET status='blocked' WHERE id=?")
      .bind(deviceId).run();
    return json({ ok: true });
  }
  if (action === "delete") {
    await env.DB.prepare("DELETE FROM owngate_devices WHERE id=?").bind(deviceId).run();
    return json({ ok: true });
  }
  return json({ ok: false, error: "unknown_action" }, 400);
}

// Admin HTML. Inner page scripts deliberately use string concatenation,
// avoiding nested template literals inside this outer HTML template.
function adminHTML() {
  return `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OWNGATE Admin</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;padding:16px;background:#0a111c;color:#e7edf7;font:14px -apple-system,BlinkMacSystemFont,sans-serif}
h1{font-size:20px;margin:0 0 12px}
h2{font-size:16px;margin:20px 0 10px;color:#9db7d8}
section{background:#111c30;border:1px solid #26354d;border-radius:12px;padding:14px;margin:10px 0}
input,button{font:inherit;padding:10px 12px;border-radius:8px;border:1px solid #2a3b53;background:#0a1322;color:#e7edf7}
button{background:#2c5cb8;border-color:#3b78d8;cursor:pointer}
button:hover{background:#3b78d8}
button.danger{background:#8a1a3d;border-color:#c02850}
button.good{background:#0d7d54;border-color:#18a573}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:8px;margin:8px 0}
.stat{background:#0a1322;border:1px solid #26354d;border-radius:10px;padding:10px}
.stat strong{display:block;font-size:22px;color:#65a9ff}
.stat small{color:#8b9bb2;font-size:11px;text-transform:uppercase;letter-spacing:.05em}
.lic{background:#0a1322;border:1px solid #26354d;border-radius:10px;padding:12px;margin:8px 0}
.lic .key{font-family:monospace;font-size:13px;background:#0d192b;padding:6px 10px;border-radius:6px;display:inline-block;color:#9fd6ff;overflow-wrap:anywhere}
.lic .meta{color:#8b9bb2;font-size:12px;margin:6px 0}
.lic .actions{margin-top:8px;display:flex;gap:6px;flex-wrap:wrap}
.lic .actions button{font-size:12px;padding:6px 10px}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.pill.active{background:#dcfce7;color:#166534}
.pill.blocked{background:#ffe4e6;color:#9f1239}
.pill.expired{background:#fef3c7;color:#92400e}
.toast{position:fixed;bottom:16px;left:16px;right:16px;background:#0d7d54;color:#fff;padding:12px;border-radius:8px;font-size:13px;display:none;z-index:100}
.toast.error{background:#8a1a3d}
.toast.show{display:block}
.hidden{display:none}
code{background:#0d192b;padding:2px 6px;border-radius:4px;font-size:12px}
</style></head><body>
<h1>OWNGATE Control</h1>
<section id="loginBox"><h2>Login</h2><div class="row">
<input id="tokenInput" type="password" placeholder="ADMIN_TOKEN" style="flex:1;min-width:180px">
<button onclick="login()">Đăng nhập</button></div></section>
<div id="appBox" class="hidden">
<section><h2>Public Key (Ed25519)</h2><div class="row">
<button onclick="showPubkey()">Xem public key</button>
<button onclick="copyPubkey()" id="copyBtn" disabled>Copy</button></div>
<pre id="pubkeyOut" style="display:none;background:#0a1322;padding:12px;border-radius:8px;overflow-wrap:anywhere;font-size:11px;margin-top:10px"></pre>
<p style="color:#8b9bb2;font-size:12px;margin-top:10px">Gửi vào bot: <code>/gatecfg pubkey=&lt;dán&gt; alg=Ed25519</code></p></section>
<section><h2>Stats</h2><div class="stats" id="statsBox">…</div></section>
<section><h2>Tạo License mới</h2><div class="row">
<input id="labelIn" placeholder="Tên/ghi chú" style="flex:1;min-width:140px">
<input id="daysIn" type="number" placeholder="Days" value="30" style="width:80px">
<input id="maxDevIn" type="number" placeholder="Max devices" value="1" style="width:110px">
<button onclick="createLicense()">Tạo</button></div>
<pre id="newKeyOut" style="display:none;background:#0d192b;padding:12px;border-radius:8px;margin-top:10px;font-size:13px"></pre></section>
<section><h2>Licenses</h2><button onclick="loadLicenses()">Làm mới</button><div id="licensesBox" style="margin-top:10px">…</div></section>
<section><h2>Devices</h2><button onclick="loadDevices()">Làm mới</button><div id="devicesBox" style="margin-top:10px">…</div></section>
</div>
<div id="toast" class="toast"></div>
<script>
let TOKEN = "";
function toast(msg, err) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = "toast show" + (err ? " error" : "");
  clearTimeout(window._tt);
  window._tt = setTimeout(() => el.classList.remove("show"), 3000);
}
async function api(path, opts) {
  const h = Object.assign({
    "Authorization": "Bearer " + TOKEN,
    "Content-Type": "application/json"
  }, (opts && opts.headers) || {});
  const r = await fetch(path, Object.assign({}, opts || {}, { headers: h }));
  const txt = await r.text();
  try { return JSON.parse(txt); }
  catch { return { ok: false, error: txt.slice(0, 200) }; }
}
function login() {
  TOKEN = document.getElementById("tokenInput").value.trim();
  if (!TOKEN) { toast("Nhập token", true); return; }
  sessionStorage.setItem("owngate_admin_token", TOKEN);
  verifyAndShow();
}
async function verifyAndShow() {
  const r = await api("/admin/api/owngate/licenses");
  if (!r || r.ok === false) {
    toast("Sai token hoặc lỗi: " + (r && r.error ? r.error : "unknown"), true);
    return;
  }
  document.getElementById("loginBox").classList.add("hidden");
  document.getElementById("appBox").classList.remove("hidden");
  renderLicenses(r);
  loadDevices();
}
function renderLicenses(r) {
  if (!r || !r.licenses) {
    document.getElementById("licensesBox").textContent = "Lỗi tải";
    return;
  }
  const s = r.stats || {};
  document.getElementById("statsBox").innerHTML = [
    '<div class="stat"><strong>' + (s.total || 0) + '</strong><small>Total</small></div>',
    '<div class="stat"><strong>' + (s.active || 0) + '</strong><small>Active</small></div>',
    '<div class="stat"><strong>' + (s.expired || 0) + '</strong><small>Expired</small></div>',
    '<div class="stat"><strong>' + (s.blocked || 0) + '</strong><small>Blocked</small></div>',
    '<div class="stat"><strong>' + (s.devices || 0) + '</strong><small>Devices</small></div>'
  ].join("");
  const box = document.getElementById("licensesBox");
  if (!r.licenses.length) { box.textContent = "(chưa có license nào)"; return; }
  box.innerHTML = "";
  for (const l of r.licenses) {
    const exp = l.expires_at ? new Date(l.expires_at * 1000).toLocaleDateString("vi-VN") : "∞";
    const pillClass = l.status === "blocked" ? "blocked" : (l.effective ? "active" : "expired");
    const pillLabel = l.status === "blocked" ? "Blocked" : (l.effective ? "Active" : "Expired");
    const div = document.createElement("div");
    div.className = "lic";
    div.innerHTML =
      '<div><span class="key"></span> <span class="pill ' + pillClass + '">' + pillLabel + '</span></div>' +
      '<div class="meta"></div>' +
      '<div class="actions">' +
      '<button class="danger" data-action="block">Block</button>' +
      '<button class="good" data-action="unblock">Unblock</button>' +
      '<button data-action="extend">+Days</button>' +
      '<button data-action="devices-reset">Reset devices</button>' +
      '<button class="danger" data-action="delete">Delete</button>' +
      '</div>';
    div.querySelector(".key").textContent = l.key || "";
    div.querySelector(".meta").textContent =
      (l.label || "?") + " · " + (l.max_devices || 1) + " device(s) · hết hạn: " + exp;
    div.querySelectorAll("button[data-action]").forEach((button) => {
      button.addEventListener("click", () => {
        const action = button.getAttribute("data-action");
        if (action === "delete" && !confirm("Xoá license này?")) return;
        let extra;
        if (action === "extend") {
          extra = prompt("Cộng thêm bao nhiêu ngày?", "30");
          if (extra === null) return;
        }
        licAct(l.hash, action, extra);
      });
    });
    box.appendChild(div);
  }
}
async function licAct(hash, action, extra) {
  let url = "/admin/api/owngate/license/" + encodeURIComponent(hash) + "/" + action;
  let opts = { method: "POST" };
  if (action === "delete") {
    url = "/admin/api/owngate/license/" + encodeURIComponent(hash);
    opts = { method: "DELETE" };
  }
  if (action === "extend") opts.body = JSON.stringify({ days: Number(extra) });
  const r = await api(url, opts);
  if (r.ok === false) toast("Lỗi: " + (r.error || "?"), true);
  else { toast("OK"); loadLicenses(); }
}
async function loadLicenses() {
  const r = await api("/admin/api/owngate/licenses");
  if (r.ok === false) { toast("Lỗi: " + (r.error || "?"), true); return; }
  renderLicenses(r);
}
async function loadDevices() {
  const r = await api("/admin/api/owngate/devices");
  const box = document.getElementById("devicesBox");
  if (!r || !r.devices) { box.textContent = "Lỗi"; return; }
  if (!r.devices.length) { box.textContent = "(chưa có device nào)"; return; }
  box.innerHTML = "";
  for (const d of r.devices) {
    const div = document.createElement("div");
    div.className = "lic";
    const last = new Date(d.last_seen * 1000).toLocaleString("vi-VN");
    div.innerHTML =
      '<div class="device-id" style="font-family:monospace;font-size:12px"></div>' +
      '<div class="meta"></div>' +
      '<div class="actions"><button class="danger" data-action="block">Block</button>' +
      '<button class="danger" data-action="delete">Delete</button></div>';
    div.querySelector(".device-id").textContent = d.id || "";
    div.querySelector(".meta").textContent =
      "app: " + (d.app_id || "?") + " · status: " + d.status + " · last seen: " + last;
    div.querySelectorAll("button[data-action]").forEach((button) => {
      button.addEventListener("click", () => {
        const action = button.getAttribute("data-action");
        if (action === "delete" && !confirm("Xoá device?")) return;
        devAct(d.id, action);
      });
    });
    box.appendChild(div);
  }
}
async function devAct(id, action) {
  const url = "/admin/api/owngate/device/" + encodeURIComponent(id) + "/" + action;
  const opts = action === "delete" ? { method: "DELETE" } : { method: "POST" };
  const r = await api(url, opts);
  if (r.ok === false) toast("Lỗi: " + (r.error || "?"), true);
  else { toast("OK"); loadDevices(); loadLicenses(); }
}
async function showPubkey() {
  const r = await api("/admin/api/owngate/pubkey", { method: "POST" });
  if (r.ok === false) { toast("Lỗi: " + (r.error || "?"), true); return; }
  const el = document.getElementById("pubkeyOut");
  el.textContent = r.public_key_b64;
  el.style.display = "block";
  document.getElementById("copyBtn").disabled = false;
  window._pubkey = r.public_key_b64;
}
async function copyPubkey() {
  if (!window._pubkey) return;
  try {
    await navigator.clipboard.writeText(window._pubkey);
    toast("Đã copy");
  } catch { toast("Không thể copy; hãy chọn và sao chép thủ công", true); }
}
async function createLicense() {
  const label = document.getElementById("labelIn").value.trim();
  const days = Number(document.getElementById("daysIn").value) || 30;
  const maxDev = Number(document.getElementById("maxDevIn").value) || 1;
  const r = await api("/admin/api/owngate/license", {
    method: "POST",
    body: JSON.stringify({ label: label, days: days, max_devices: maxDev })
  });
  if (r.ok === false) { toast("Lỗi: " + (r.error || "?"), true); return; }
  const el = document.getElementById("newKeyOut");
  el.textContent = r.key + "  (hết hạn sau " + days + " ngày, " + maxDev + " device)";
  el.style.display = "block";
  loadLicenses();
}
document.addEventListener("DOMContentLoaded", () => {
  const saved = sessionStorage.getItem("owngate_admin_token");
  if (saved) {
    TOKEN = saved;
    document.getElementById("tokenInput").value = saved;
    verifyAndShow();
  }
});
</script></body></html>`;
}

// Worker entry point
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    const m = req.method;

    if (m === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    try {
      if (p === "/api/v1/validate" && m === "POST") {
        const b = await readBody(req);
        if (b && (b.protocol === 2 || b.release_id !== undefined)) {
          return handleZyrexValidate(env, b);
        }
        return handleValidate(req, env, b);
      }
      if (p === "/api/v2/challenge" && m === "POST") {
        const b = await readBody(req);
        return handleZyrexChallenge(env, b);
      }
      // Public key công khai — để bot/dylib tự lấy, khỏi copy tay từ trang admin.
      if (p === "/api/v1/pubkey" && (m === "GET" || m === "POST")) {
        const { pubB64 } = await ensureKey(env);
        return json({ ok: true, alg: "Ed25519", public_key_b64: pubB64 });
      }
      if (p === "/admin" && m === "GET") {
        return new Response(adminHTML(), {
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      if (p === "/" || p === "/health") {
        return json({ ok: true, service: "owngate-worker", version: "1.2" });
      }

      if (p.startsWith("/admin/api/")) {
        if (!(await isAdmin(req, env))) {
          return json({ ok: false, error: "unauthorized" }, 401);
        }

        if (p === "/admin/api/owngate/pubkey" && m === "POST") return adminPubkey(env);
        if (p === "/admin/api/owngate/license" && m === "POST") return adminCreateLicense(req, env);
        if (p === "/admin/api/owngate/licenses" && m === "GET") return adminListLicenses(env);
        if (p === "/admin/api/owngate/devices" && m === "GET") return adminListDevices(env);

        const licAct = p.match(
          /^\/admin\/api\/owngate\/license\/([a-f0-9]+)\/(block|unblock|extend|devices-reset|delete)$/
        );
        if (licAct) {
          const action = licAct[2];
          if (action === "delete" && m === "DELETE") {
            return adminLicenseAction(req, env, licAct[1], "delete");
          }
          if (m === "POST") return adminLicenseAction(req, env, licAct[1], action);
        }

        const licDel = p.match(/^\/admin\/api\/owngate\/license\/([a-f0-9]+)$/);
        if (licDel && m === "DELETE") {
          return adminLicenseAction(req, env, licDel[1], "delete");
        }

        const devAct = p.match(/^\/admin\/api\/owngate\/device\/([^/]+)\/(block|delete)$/);
        if (devAct) {
          if (devAct[2] === "delete" && m === "DELETE") {
            return adminDeviceAction(env, devAct[1], "delete");
          }
          if (m === "POST") return adminDeviceAction(env, devAct[1], devAct[2]);
        }

        return json({ ok: false, error: "unknown_admin_route" }, 404);
      }

      return json({ ok: false, error: "not_found" }, 404);
    } catch (e) {
      console.error("owngate-worker-fatal", String(e), e?.stack);
      return json({ ok: false, error: "internal_error", detail: String(e) }, 500);
    }
  },
};
