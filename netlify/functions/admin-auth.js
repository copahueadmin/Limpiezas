// (Tanda 864) Acceso de ADMINISTRADOR verificado en el SERVIDOR (Netlify Function).
//
// Por qué existe: antes el usuario y la clave de Admin estaban escritos en el código de la página (cualquiera que abriera "ver código
// fuente" los leía) y la clave además viajaba a la base de datos en texto plano. Ahora la página NO conoce ningún dato de acceso: manda lo
// que la persona escribe a esta función, que lo compara contra datos guardados SOLO en las variables de entorno de Netlify
// (Site settings → Environment variables). Nada de eso está en el HTML ni en GitHub.
//
// Variables de entorno (se generan con "generador_acceso_admin.html", que corre en tu computadora sin enviar nada a ningún lado):
//   ADMIN_USER            usuario de administrador (el que quieras; no es secreto por sí solo, pero no está en el código)
//   ADMIN_PASS_HASH       "pbkdf2-sha256$<vueltas>$<sal base64>$<hash base64>"  → la clave NUNCA se guarda, solo su huella con sal
//   ADMIN_TOTP_SECRET     clave base32 del autenticador (Google Authenticator / Microsoft Authenticator / Authy): código de 6 dígitos
//   ADMIN_SESSION_SECRET  texto largo al azar con el que se firman las sesiones (si cambia, se cierran todas las sesiones de admin)
//
// Medidas: huella lenta (PBKDF2-SHA256, 600.000 vueltas) · segundo factor obligatorio (TOTP, con anti-repetición del mismo código) ·
// comparaciones en tiempo constante · demora fija ante cada intento · bloqueo progresivo por IP y global tras intentos fallidos ·
// sesiones firmadas (HMAC-SHA256) que vencen a las 8 hs · solo acepta pedidos del propio sitio · mensajes de error genéricos (no dice si
// falló el usuario, la clave o el código).
//
// Acciones (POST JSON): {action:"status"} · {action:"login",user,pass,code} · {action:"verify",token} · {action:"reauth",token,pass}
const crypto = require("crypto");

const SESSION_MS = 8 * 60 * 60 * 1000;
const WIN = 15 * 60 * 1000;          // ventana de intentos
const MAX_IP = 5;                     // intentos fallidos por IP en la ventana
const MAX_GLOBAL = 20;                // intentos fallidos totales en la ventana
const LOCK_MS = 15 * 60 * 1000;

// Memoria de la instancia (Netlify reutiliza la instancia mientras está "tibia"; es una barrera extra, la defensa principal es el 2º factor y la huella lenta)
const fails = new Map();              // ip -> [timestamps]
let gFails = [];
let lockedUntil = 0;
let lastTotpCounter = -1;

const H = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const out = (code, obj) => ({ statusCode: code, headers: H, body: JSON.stringify(obj) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function b64u(buf) { return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function fromB64u(s) { s = String(s).replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Buffer.from(s, "base64"); }
function sha(s) { return crypto.createHash("sha256").update(String(s)).digest(); }
function safeEq(a, b) { return crypto.timingSafeEqual(sha(a), sha(b)); }   // compara las huellas (mismo largo siempre)

function base32Decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  s = String(s || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = "", out = [];
  for (const c of s) bits += A.indexOf(c).toString(2).padStart(5, "0");
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totpAt(secret, counter) {
  const key = base32Decode(secret);
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1000000).padStart(6, "0");
}
// devuelve el contador válido (o -1). Acepta la franja anterior y siguiente por si el reloj del celular está algo corrido.
function totpCheck(secret, code) {
  code = String(code || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return -1;
  const now = Math.floor(Date.now() / 30000);
  let ok = -1;
  for (const d of [-1, 0, 1]) { if (safeEq(totpAt(secret, now + d), code)) ok = now + d; }   // sin cortar antes: tiempo constante
  return ok;
}
function pbkdf2Verify(pass, stored) {
  return new Promise((resolve) => {
    try {
      const p = String(stored || "").split("$");
      if (p.length !== 4 || p[0] !== "pbkdf2-sha256") return resolve(false);
      const iter = parseInt(p[1], 10), salt = Buffer.from(p[2], "base64"), want = Buffer.from(p[3], "base64");
      if (!(iter >= 100000) || !salt.length || !want.length) return resolve(false);
      crypto.pbkdf2(String(pass), salt, iter, want.length, "sha256", (e, dk) => resolve(!e && dk.length === want.length && crypto.timingSafeEqual(dk, want)));
    } catch (e) { resolve(false); }
  });
}
function sign(payload, secret) {
  const body = b64u(JSON.stringify(payload));
  const mac = b64u(crypto.createHmac("sha256", secret).update(body).digest());
  return body + "." + mac;
}
function readToken(token, secret) {
  try {
    const [body, mac] = String(token || "").split(".");
    if (!body || !mac) return null;
    const want = b64u(crypto.createHmac("sha256", secret).update(body).digest());
    if (!safeEq(mac, want)) return null;
    const p = JSON.parse(fromB64u(body).toString("utf8"));
    if (!p || p.sub !== "admin" || !(p.exp > Date.now())) return null;
    return p;
  } catch (e) { return null; }
}
function cfg() {
  const c = { user: process.env.ADMIN_USER, hash: process.env.ADMIN_PASS_HASH, totp: process.env.ADMIN_TOTP_SECRET, secret: process.env.ADMIN_SESSION_SECRET };
  c.ok = !!(c.user && c.hash && c.totp && c.secret && String(c.secret).length >= 32);
  return c;
}
function clientIp(event) {
  const h = event.headers || {};
  return String(h["x-nf-client-connection-ip"] || h["client-ip"] || (h["x-forwarded-for"] || "").split(",")[0] || "?").trim();
}
function sameOrigin(event) {
  const h = event.headers || {};
  const o = h.origin || h.Origin;
  if (!o) return true;                                   // pedidos sin Origin (mismo sitio / herramientas): se siguen controlando por clave+código
  try { return new URL(o).host === (h.host || h.Host); } catch (e) { return false; }
}
function prune(now) {
  gFails = gFails.filter((t) => now - t < WIN);
  for (const [ip, a] of fails) { const b = a.filter((t) => now - t < WIN); if (b.length) fails.set(ip, b); else fails.delete(ip); }
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") return out(405, { ok: false, error: "Método no permitido" });
  if (!sameOrigin(event)) return out(403, { ok: false, error: "Origen no permitido" });
  let b = {};
  try { b = JSON.parse(event.body || "{}"); } catch (e) { return out(400, { ok: false, error: "Pedido inválido" }); }
  const c = cfg();
  const action = String(b.action || "");

  if (action === "status") return out(200, { ok: true, configured: c.ok });
  if (!c.ok) return out(200, { ok: false, configured: false, error: "El acceso de administrador todavía no está configurado en Netlify." });

  if (action === "verify") {
    const p = readToken(b.token, c.secret);
    return out(200, { ok: !!p, exp: p ? p.exp : 0 });
  }

  const ip = clientIp(event), now = Date.now();
  prune(now);

  if (action === "reauth") {                              // volver a pedir la clave antes de acciones delicadas (ej. reestablecer usuarios)
    if (!readToken(b.token, c.secret)) return out(200, { ok: false, error: "Sesión vencida" });
    if (now < lockedUntil) return out(429, { ok: false, error: "Demasiados intentos. Probá más tarde." });
    await sleep(500);
    const ok = await pbkdf2Verify(b.pass, c.hash);
    if (!ok) { gFails.push(now); fails.set(ip, [...(fails.get(ip) || []), now]); if (gFails.length >= MAX_GLOBAL) lockedUntil = now + LOCK_MS; }
    return out(200, { ok });
  }

  if (action === "login") {
    if (now < lockedUntil || (fails.get(ip) || []).length >= MAX_IP) {
      await sleep(800);
      return out(429, { ok: false, error: "Demasiados intentos. Esperá unos minutos antes de volver a probar." });
    }
    await sleep(700 + Math.floor(Math.random() * 300));  // demora fija ante cada intento (frena fuerza bruta y mide igual acierto o error)
    const userOk = safeEq(String(b.user || "").trim(), c.user);
    const passOk = await pbkdf2Verify(b.pass, c.hash);   // siempre se calcula, aunque el usuario esté mal
    const ctr = totpCheck(c.totp, b.code);
    const codeOk = ctr >= 0 && ctr > lastTotpCounter;    // un mismo código no sirve dos veces
    if (userOk && passOk && codeOk) {
      lastTotpCounter = ctr;
      fails.delete(ip);
      const exp = now + SESSION_MS;
      const token = sign({ sub: "admin", iat: now, exp, jti: b64u(crypto.randomBytes(12)) }, c.secret);
      return out(200, { ok: true, token, exp });
    }
    gFails.push(now); fails.set(ip, [...(fails.get(ip) || []), now]);
    if (gFails.length >= MAX_GLOBAL) lockedUntil = now + LOCK_MS;
    return out(200, { ok: false, error: "Datos incorrectos" });
  }
  return out(400, { ok: false, error: "Acción desconocida" });
};
// para pruebas
exports._t = { totpAt, base32Decode, pbkdf2Verify, readToken, sign };
