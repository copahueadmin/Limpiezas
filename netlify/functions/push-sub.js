// (v875) Avisos con la app cerrada (Web Push) -- PARTE 1: alta/baja de dispositivos.
// La app (index.html) llama acá cuando alguien activa «Avisos con la app cerrada». Se guarda la suscripción del dispositivo
// (dirección del servicio de avisos del navegador + claves públicas) en Firestore, documento estado/ch_pushsubs.
// No usa librerías externas ni cuesta nada. Necesita las MISMAS variables FIREBASE_CLIENT_EMAIL / FIREBASE_PRIVATE_KEY que ya usan los mails de cumpleaños.
// Ver push-avisos.js (PARTE 2: el que manda los avisos) para el resto de la configuración.
const crypto = require("crypto");
function base64url(input) {
  return Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Normaliza la clave privada de la cuenta de servicio (variable de Netlify) para que OpenSSL 3 la pueda leer.
// Acepta: PEM con saltos reales, con "\n" literales, entre comillas, con \r, en una sola línea con espacios,
// el JSON completo de la cuenta de servicio, o el PEM codificado en base64.
function normalizePrivateKey(raw) {
  let s = String(raw == null ? "" : raw).trim();
  if (!s) return "";
  if (s[0] === "{") { try { const j = JSON.parse(s); if (j && j.private_key) s = String(j.private_key); } catch (e) {} }
  s = s.trim().replace(/^["'`]+|["'`,;]+$/g, "").trim();
  if (!/-----BEGIN/.test(s)) {
    try { const d = Buffer.from(s, "base64").toString("utf8"); if (/-----BEGIN/.test(d)) s = d; } catch (e) {}
  }
  s = s.replace(/\\r/g, "").replace(/\\n/g, "\n").replace(/\r/g, "");
  const m = s.match(/-----BEGIN ([A-Z ]+)-----([\s\S]*?)-----END \1-----/);
  if (m) {
    const body = m[2].replace(/[^A-Za-z0-9+\/=]/g, "");
    s = "-----BEGIN " + m[1] + "-----\n" + (body.match(/.{1,64}/g) || []).join("\n") + "\n-----END " + m[1] + "-----\n";
  }
  return s;
}
function unescapePrivateKey(raw) {
  return normalizePrivateKey(raw);
}

async function getAccessToken(clientEmail, privateKeyPem) {
  const header = { alg: "RS256", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const claim = {
    iss: clientEmail,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  };
  const unsigned = base64url(JSON.stringify(header)) + "." + base64url(JSON.stringify(claim));
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(unsigned);
  signer.end();
  const signature = signer
    .sign(privateKeyPem)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  const jwt = unsigned + "." + signature;

  const resp = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body:
      "grant_type=" +
      encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") +
      "&assertion=" +
      encodeURIComponent(jwt),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.access_token) {
    throw new Error("No se pudo obtener el token de acceso de Google: " + JSON.stringify(data));
  }
  return data.access_token;
}

// Lee un documento de la colección "estado" (la misma que usa el navegador vía
// fsDB.collection("estado").doc(key)) por su REST API, y devuelve el JSON ya parseado que había en
// el campo `v` (el mismo shape que graba cloudPush() en el HTML: {v: rawJSON, t: timestamp}).
async function readEstadoKey(projectId, accessToken, key, fallback) {
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/estado/${key}`;
  const resp = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (resp.status === 404) return fallback;
  const data = await resp.json().catch(() => null);
  if (!resp.ok || !data) return fallback;
  const raw = data.fields && data.fields.v && data.fields.v.stringValue;
  if (typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw);
  } catch (e) {
    return fallback;
  }
}

// Escribe (reemplazando entero) el documento de control ch_cumpleemailenviado -- es un documento
// propio de esta función, no lo lee ni lo necesita el navegador, así que no hace falta darlo de alta
// en K/D del HTML: solo evita mandar 2 veces el mismo mail si la función se llega a disparar más de
async function writeEstadoKey(projectId, accessToken, key, obj) {
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/estado/${key}`;
  const body = { fields: { v: { stringValue: JSON.stringify(obj) }, t: { integerValue: String(Date.now()) } } };
  const resp = await fetch(url, { method: "PATCH", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!resp.ok) { const d = await resp.json().catch(() => ({})); throw new Error("No se pudo guardar " + key + ": " + JSON.stringify(d)); }
}
async function firebaseToken() {
  const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
  const privateKey = unescapePrivateKey(process.env.FIREBASE_PRIVATE_KEY);
  if (!clientEmail || !privateKey) return null;
  return await getAccessToken(clientEmail, privateKey);
}
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "limpiezas-e3e75";
const SUBS_KEY = "ch_pushsubs";   // suscripciones de los dispositivos (documento propio de estas funciones)
const CTL_KEY = "ch_pushctl";     // marca del último aviso ya enviado

const ROLES_OK = ["rec", "mant"];
function originOk(h) {
  const o = String(h.origin || h.Origin || "");
  if (!o) return false;
  try {
    const host = new URL(o).hostname;
    const extra = String(process.env.PUSH_ALLOWED_HOSTS || "").split(",").map((s) => s.trim()).filter(Boolean);
    return host === "hotelcopahue.site" || host.endsWith(".hotelcopahue.site") || host.endsWith(".netlify.app") || host === "localhost" || extra.includes(host);
  } catch (e) { return false; }
}
function reply(code, obj, origin) {
  return { statusCode: code, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": origin || "*", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin" }, body: JSON.stringify(obj) };
}
exports.handler = async (event) => {
  const origin = (event.headers && (event.headers.origin || event.headers.Origin)) || "";
  if (event.httpMethod === "OPTIONS") return reply(204, {}, origin);
  if (event.httpMethod !== "POST") return reply(405, { ok: false, error: "metodo" }, origin);
  if (!originOk(event.headers || {})) return reply(403, { ok: false, error: "origen" }, origin);
  let b; try { b = JSON.parse(event.body || "{}"); } catch (e) { return reply(400, { ok: false, error: "json" }, origin); }
  const sub = b && b.sub, action = b && b.action;
  const ep = sub && typeof sub.endpoint === "string" ? sub.endpoint : "";
  if (!/^https:\/\//.test(ep) || ep.length > 600) return reply(400, { ok: false, error: "suscripcion" }, origin);
  const id = crypto.createHash("sha256").update(ep).digest("hex").slice(0, 20);
  try {
    const token = await firebaseToken();
    if (!token) return reply(503, { ok: false, error: "sin-credenciales" }, origin);
    const subs = await readEstadoKey(PROJECT_ID, token, SUBS_KEY, {});
    if (action === "off") {
      delete subs[id];
    } else {
      const k = sub.keys || {};
      if (typeof k.p256dh !== "string" || typeof k.auth !== "string" || k.p256dh.length > 200 || k.auth.length > 60) return reply(400, { ok: false, error: "claves" }, origin);
      const role = String(b.role || "");
      if (!ROLES_OK.includes(role)) return reply(400, { ok: false, error: "rol" }, origin);
      if (!subs[id] && Object.keys(subs).length >= 400) return reply(507, { ok: false, error: "lleno" }, origin);
      subs[id] = { sub: { endpoint: ep, keys: { p256dh: k.p256dh, auth: k.auth } }, role, rid: String(b.rid || "").slice(0, 60), t: Date.now() };
    }
    await writeEstadoKey(PROJECT_ID, token, SUBS_KEY, subs);
    return reply(200, { ok: true, n: Object.keys(subs).length }, origin);
  } catch (e) {
    console.warn("push-sub", e && e.message);
    return reply(500, { ok: false, error: "servidor" }, origin);
  }
};
