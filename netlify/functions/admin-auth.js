// (Tanda 864) Acceso de ADMINISTRADOR verificado en el SERVIDOR (Netlify Function).
//
// Por qué existe: antes el usuario y la clave de Admin estaban escritos en el código de la página (cualquiera que abriera "ver código
// fuente" los leía) y la clave además viajaba a la base de datos en texto plano. Ahora la página NO conoce ningún dato de acceso: manda lo
// que la persona escribe a esta función, que lo compara contra datos guardados SOLO en las variables de entorno de Netlify
// (Site settings → Environment variables). Nada de eso está en el HTML ni en GitHub.
//
// (Tanda 871) Ahora puede haber VARIAS personas con acceso, cada una con su usuario y su clave, y SIN autenticador (el código de 6 dígitos
// pasó a ser opcional). Variable de entorno (se genera con "generador_acceso_admin.html", que corre en tu computadora sin enviar nada):
//   ADMIN_USERS           lista en JSON: [{"u":"usuario","h":"pbkdf2-sha256$<vueltas>$<sal>$<hash>"}, ...]  → las claves NUNCA se guardan, solo su huella con sal
// Opcionales:
//   ADMIN_SESSION_SECRET  texto al azar extra para firmar las sesiones (no hace falta). Las sesiones siempre se firman también con la lista de usuarios: al agregar/quitar a alguien se cierran todas.
//   ADMIN_REQUIRE_CODE    "1" + ADMIN_TOTP_SECRET → vuelve a pedir el código de 6 dígitos del autenticador además de la clave.
// Compatibilidad (v864-v870): ADMIN_USER + ADMIN_PASS_HASH (+ ADMIN_TOTP_SECRET) siguen funcionando; si NO hay ADMIN_USERS y hay ADMIN_TOTP_SECRET, el código sigue siendo obligatorio.
//
// Medidas: huella lenta (PBKDF2-SHA256, 600.000 vueltas) · segundo factor opcional (TOTP, con anti-repetición del mismo código) ·
// comparaciones en tiempo constante · demora fija ante cada intento · bloqueo progresivo por IP y global tras intentos fallidos ·
// sesiones firmadas (HMAC-SHA256) que vencen a las 8 hs · solo acepta pedidos del propio sitio · mensajes de error genéricos (no dice si
// falló el usuario, la clave o el código).
//
// Acciones (POST JSON): {action:"status"} · {action:"login",user,pass,code?} · {action:"verify",token} · {action:"reauth",token,pass}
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
function parseUsers() {
  const list = [];
  const raw = process.env.ADMIN_USERS;
  if (raw) {
    try {
      const a = JSON.parse(raw);
      if (Array.isArray(a)) for (const x of a) {
        const u = String((x && (x.u || x.user)) || "").trim(), h = String((x && (x.h || x.hash)) || "").trim();
        if (u && h) list.push({ u, h });
      }
    } catch (e) { /* JSON mal pegado: queda sin usuarios y se informa como "sin configurar" */ }
  }
  if (process.env.ADMIN_USER && process.env.ADMIN_PASS_HASH) list.push({ u: String(process.env.ADMIN_USER).trim(), h: String(process.env.ADMIN_PASS_HASH).trim() });
  return list;
}
function cfg() {
  const users = parseUsers();
  const totp = process.env.ADMIN_TOTP_SECRET || "";
  const needCode = !!totp && (!process.env.ADMIN_USERS || process.env.ADMIN_REQUIRE_CODE === "1");
  // La clave de firma de sesiones se deriva SIEMPRE también de la lista de usuarios: al agregar/quitar/cambiar a alguien, las sesiones abiertas dejan de valer.
  const secret = users.length ? crypto.createHash("sha256").update("copahue-admin-session|" + (process.env.ADMIN_SESSION_SECRET || "") + "|" + (process.env.ADMIN_USERS || "") + "|" + (process.env.ADMIN_PASS_HASH || "")).digest("hex") : "";
  return { users, totp, needCode, secret, ok: users.length > 0 && String(secret).length >= 32 };
}
function findUser(c, name) {
  const n = String(name || "").trim().toLowerCase();
  return c.users.find((x) => x.u.toLowerCase() === n) || null;
}
const DUMMY_HASH = "pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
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

  if (action === "status") return out(200, { ok: true, configured: c.ok, needCode: c.needCode, users: c.users.length });
  if (!c.ok) return out(200, { ok: false, configured: false, error: "El acceso de administrador todavía no está configurado en Netlify." , needCode: false });

  if (action === "verify") {
    const p = readToken(b.token, c.secret);
    return out(200, { ok: !!p, exp: p ? p.exp : 0, user: p ? p.usr : "" });
  }

  const ip = clientIp(event), now = Date.now();
  prune(now);

  if (action === "reauth") {                              // volver a pedir la clave antes de acciones delicadas (ej. reestablecer usuarios)
    const tk = readToken(b.token, c.secret);
    if (!tk) return out(200, { ok: false, error: "Sesión vencida" });
    if (now < lockedUntil) return out(429, { ok: false, error: "Demasiados intentos. Probá más tarde." });
    await sleep(500);
    const me = findUser(c, tk.usr);
    const ok = await pbkdf2Verify(b.pass, me ? me.h : DUMMY_HASH) && !!me;
    if (!ok) { gFails.push(now); fails.set(ip, [...(fails.get(ip) || []), now]); if (gFails.length >= MAX_GLOBAL) lockedUntil = now + LOCK_MS; }
    return out(200, { ok });
  }

  if (action === "login") {
    if (now < lockedUntil || (fails.get(ip) || []).length >= MAX_IP) {
      await sleep(800);
      return out(429, { ok: false, error: "Demasiados intentos. Esperá unos minutos antes de volver a probar." });
    }
    await sleep(700 + Math.floor(Math.random() * 300));  // demora fija ante cada intento (frena fuerza bruta y mide igual acierto o error)
    const me = findUser(c, b.user);
    const passOk = await pbkdf2Verify(b.pass, me ? me.h : DUMMY_HASH) && !!me;   // siempre se calcula, aunque el usuario esté mal (mismo tiempo)
    let codeOk = true, ctr = -1;
    if (c.needCode) {
      const given = String(b.code || "").replace(/\s+/g, "");
      ctr = totpCheck(c.totp, given);
      codeOk = ctr >= 0 && ctr > lastTotpCounter;      // un mismo código no sirve dos veces
    }
    if (passOk && codeOk) {
      if (c.needCode) lastTotpCounter = ctr;
      fails.delete(ip);
      const exp = now + SESSION_MS;
      const token = sign({ sub: "admin", usr: me.u, iat: now, exp, jti: b64u(crypto.randomBytes(12)) }, c.secret);
      return out(200, { ok: true, token, exp, user: me.u });
    }
    gFails.push(now); fails.set(ip, [...(fails.get(ip) || []), now]);
    if (gFails.length >= MAX_GLOBAL) lockedUntil = now + LOCK_MS;
    return out(200, { ok: false, error: "Datos incorrectos" });
  }
  return out(400, { ok: false, error: "Acción desconocida" });
};
// para pruebas
exports._t = { totpAt, base32Decode, pbkdf2Verify, readToken, sign, parseUsers, cfg };
