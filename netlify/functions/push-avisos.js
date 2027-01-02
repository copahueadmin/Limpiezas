// (v875) Avisos con la app cerrada (Web Push) -- PARTE 2: envío.
// Función PROGRAMADA (cada 2 minutos, ver netlify.toml). Lee el registro de notificaciones que la propia app ya sincroniza (estado/ch_nlog:
// habitación lista, problema reportado, volvió a proceso, camas, sin blancos) y, por cada aviso nuevo, manda un Web Push a los dispositivos
// suscriptos (estado/ch_pushsubs) del área que corresponde. Es gratis: usa Netlify Functions + el servicio de avisos del navegador (FCM/Apple/Mozilla).
// Sin librerías externas: el cifrado (RFC 8291 aes128gcm) y la firma VAPID (ES256) están hechos con `crypto` de Node.
//
// CONFIGURACIÓN (una sola vez, en Netlify -> Site configuration -> Environment variables):
//   VAPID_PRIVATE_KEY = la clave privada de avisos que se entregó junto con esta versión (una línea de ~43 caracteres). Scope: Functions.
//   (FIREBASE_CLIENT_EMAIL y FIREBASE_PRIVATE_KEY ya están cargadas por los mails de cumpleaños.)
//   Opcionales: VAPID_PUBLIC_KEY (si no se carga se usa la que viene en el código), VAPID_SUBJECT (contacto; por defecto la web del hotel).
// Mientras falte VAPID_PRIVATE_KEY la función no hace nada (queda un aviso en los registros).
// Primera corrida: solo toma como base la hora actual (no manda avisos viejos). Solo se avisa lo ocurrido en los últimos 15 minutos.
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

const VAPID_PUBLIC_DEFAULT = "BPGahLkmrd7EiYzIZ0dCgkUJ00E7CWvqmhrZnMR5AAYxUz9GqlWv0U5hTPngz3_Bs-Dc1OIAX9CqSliueSoNbIU";
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const unb64u = (s) => Buffer.from(String(s || ""), "base64url");
function hmac(key, data) { return crypto.createHmac("sha256", key).update(data).digest(); }

function vapidAuth(endpoint, pub, priv, subject) {
  const aud = new URL(endpoint).origin;
  const head = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const claims = b64u(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject }));
  const pubBuf = unb64u(pub);
  const key = crypto.createPrivateKey({ key: { kty: "EC", crv: "P-256", x: b64u(pubBuf.subarray(1, 33)), y: b64u(pubBuf.subarray(33, 65)), d: b64u(unb64u(priv)) }, format: "jwk" });
  const sig = crypto.sign("sha256", Buffer.from(head + "." + claims), { key, dsaEncoding: "ieee-p1363" });
  return "vapid t=" + head + "." + claims + "." + b64u(sig) + ", k=" + pub;
}

// RFC 8291 (aes128gcm). Devuelve el cuerpo cifrado listo para enviar.
function encryptPayload(sub, payloadBuf, saltOpt, asOpt) {
  const uaPub = unb64u(sub.keys.p256dh), authSecret = unb64u(sub.keys.auth);
  const as = crypto.createECDH("prime256v1");
  if (asOpt) as.setPrivateKey(asOpt); else as.generateKeys();
  const asPub = as.getPublicKey();
  const ecdh = as.computeSecret(uaPub);
  const prkKey = hmac(authSecret, ecdh);
  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0"), uaPub, asPub]);
  const ikm = hmac(prkKey, Buffer.concat([keyInfo, Buffer.from([1])]));
  const salt = saltOpt || crypto.randomBytes(16);
  const prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.concat([Buffer.from("Content-Encoding: aes128gcm\0"), Buffer.from([1])])).subarray(0, 16);
  const nonce = hmac(prk, Buffer.concat([Buffer.from("Content-Encoding: nonce\0"), Buffer.from([1])])).subarray(0, 12);
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const enc = Buffer.concat([cipher.update(Buffer.concat([payloadBuf, Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([asPub.length]), asPub, enc]);
}

async function sendPush(sub, payload, pub, priv, subject) {
  const body = encryptPayload(sub, Buffer.from(JSON.stringify(payload)));
  const resp = await fetch(sub.endpoint, {
    method: "POST",
    headers: { Authorization: vapidAuth(sub.endpoint, pub, priv, subject), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "3600", Urgency: "high" },
    body,
  });
  return resp.status;
}

// Qué avisos salen y para qué áreas (los mismos tipos que el registro de la campana de Recepción).
const TIPOS = {
  fin: { roles: ["rec"], title: "Habitación lista" },
  reopen: { roles: ["rec"], title: "Volvió a proceso" },
  cama: { roles: ["rec"], title: "Camas actualizadas" },
  sinblancos: { roles: ["rec"], title: "Habitación sin blancos" },
  problema: { roles: ["rec", "mant"], title: "Problema reportado" },
};

exports.handler = async () => {
  try {
    const priv = process.env.VAPID_PRIVATE_KEY;
    if (!priv) { console.warn("push-avisos: falta VAPID_PRIVATE_KEY (ver el principio de este archivo)."); return { statusCode: 200, body: "sin-clave" }; }
    const pub = process.env.VAPID_PUBLIC_KEY || VAPID_PUBLIC_DEFAULT;
    const subject = process.env.VAPID_SUBJECT || "https://www.hotelcopahue.site";
    const token = await firebaseToken();
    if (!token) { console.warn("push-avisos: faltan FIREBASE_CLIENT_EMAIL/FIREBASE_PRIVATE_KEY."); return { statusCode: 200, body: "sin-firebase" }; }
    const now = Date.now();
    const log = await readEstadoKey(PROJECT_ID, token, "ch_nlog", []);
    const ctl = await readEstadoKey(PROJECT_ID, token, CTL_KEY, null);
    const list = Array.isArray(log) ? log : [];
    if (!ctl || typeof ctl.last !== "number") {
      await writeEstadoKey(PROJECT_ID, token, CTL_KEY, { last: now });
      return { statusCode: 200, body: "base" };
    }
    const nuevos = list.filter((e) => e && typeof e.ts === "number" && e.ts > ctl.last && TIPOS[e.tipo]).sort((a, b) => a.ts - b.ts);
    const maxTs = list.reduce((m, e) => (e && typeof e.ts === "number" && e.ts > m ? e.ts : m), ctl.last);
    if (!nuevos.length) { if (maxTs > ctl.last) await writeEstadoKey(PROJECT_ID, token, CTL_KEY, { last: maxTs }); return { statusCode: 200, body: "nada" }; }
    const recientes = nuevos.filter((e) => now - e.ts < 15 * 60000);
    const subs = await readEstadoKey(PROJECT_ID, token, SUBS_KEY, {});
    const ids = Object.keys(subs);
    let enviados = 0, borrar = [];
    for (const id of ids) {
      const s = subs[id];
      const mios = recientes.filter((e) => TIPOS[e.tipo].roles.includes(s.role));
      if (!mios.length) continue;
      const msgs = mios.length <= 3
        ? mios.map((e) => ({ title: TIPOS[e.tipo].title + (e.room ? " · Hab " + e.room : ""), body: String(e.detalle || "").slice(0, 160), tag: "copahue-" + e.tipo + "-" + (e.room || e.ts), url: "/" }))
        : [{ title: mios.length + " avisos nuevos", body: "Abrí la app para verlos.", tag: "copahue-resumen", url: "/" }];
      for (const m of msgs) {
        try {
          const st = await sendPush(s.sub, m, pub, priv, subject);
          if (st === 404 || st === 410) { borrar.push(id); break; }
          if (st >= 200 && st < 300) enviados++; else console.warn("push-avisos: respuesta", st);
        } catch (e) { console.warn("push-avisos: error de envío", e && e.message); }
      }
    }
    if (borrar.length) { borrar.forEach((id) => delete subs[id]); await writeEstadoKey(PROJECT_ID, token, SUBS_KEY, subs).catch(() => {}); }
    await writeEstadoKey(PROJECT_ID, token, CTL_KEY, { last: maxTs });
    console.log("push-avisos: eventos nuevos " + nuevos.length + ", avisos enviados " + enviados + ", dispositivos dados de baja " + borrar.length);
    return { statusCode: 200, body: "ok" };
  } catch (e) {
    console.warn("push-avisos", e && e.message);
    return { statusCode: 200, body: "error" };
  }
};
module.exports._test = { encryptPayload, vapidAuth };
