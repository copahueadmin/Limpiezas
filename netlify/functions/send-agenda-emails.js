// (v876) Función serverless PROGRAMADA de Netlify para la AGENDA (Administración, Coordinación, Gerencia y las áreas a las que el administrador se la habilite).
// Corre cada 5 minutos (ver netlify.toml). Lee de Firestore el doc `estado/ch_agenda` (lo que cada persona carga en su Agenda) y manda por mail,
// a los correos que cada persona configuró en SU Agenda ("Mis correos"), los avisos / alertas / recordatorios a la hora elegida (hora de Argentina, UTC-3),
// y el resumen diario si lo activó. Usa las MISMAS variables de entorno que send-probation-alerts.js: FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY, RESEND_API_KEY.
// No hace falta ninguna variable nueva. Guarda qué ya envió en `estado/ch_agendaenviados` (propio de esta función) para no repetir nunca un mail.
// Si se activa la Agenda y la hora ya pasó hace más de 3 horas, ese mail atrasado NO se manda (evita mails viejos de golpe).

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


const MESES = ["enero","febrero","marzo","abril","mayo","junio","julio","agosto","septiembre","octubre","noviembre","diciembre"];
const DIAS = ["domingo","lunes","martes","miércoles","jueves","viernes","sábado"];
const TIPOS = {
  recordatorio: { emoji: "🔔", lbl: "Recordatorio", color: "#14392a" },
  aviso: { emoji: "📌", lbl: "Aviso", color: "#1d4ed8" },
  alerta: { emoji: "🚨", lbl: "Alerta", color: "#b91c1c" },
};
const MAX_ATRASO_MIN = 180;

function escapeHtml(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
function pad(n) { return (n < 10 ? "0" : "") + n; }

// Fecha/hora "de pared" en Argentina (UTC-3, sin horario de verano) a partir de un timestamp UTC.
function nowArg(ms) {
  const d = new Date(ms - 3 * 3600 * 1000);
  return { iso: d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()), min: d.getUTCHours() * 60 + d.getUTCMinutes(), dow: d.getUTCDay(), dom: d.getUTCDate(), date: d };
}
function hmToMin(h) { const m = /^(\d{1,2}):(\d{2})$/.exec(String(h || "")); return m ? Math.min(23, +m[1]) * 60 + Math.min(59, +m[2]) : null; }
function isoParts(iso) { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(iso || "")); return m ? { y: +m[1], m: +m[2], d: +m[3] } : null; }
function isoDow(iso) { const p = isoParts(iso); return new Date(Date.UTC(p.y, p.m - 1, p.d)).getUTCDay(); }
function fmtFecha(iso) { const p = isoParts(iso); if (!p) return iso; return DIAS[isoDow(iso)] + " " + p.d + " de " + MESES[p.m - 1]; }

function addDaysIso(iso, n) { const p = isoParts(iso); const d = new Date(Date.UTC(p.y, p.m - 1, p.d + n)); return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()); }
// ¿La tarea ocurre ese día? (misma regla que la pantalla: none / daily / everyN / weekly / monthly / yearly, desde su fecha de inicio y hasta `end`)
function occursOn(t, iso) {
  if (!t || !isoParts(t.d) || !isoParts(iso)) return false;
  if (iso < t.d) return false;
  if (t.end && iso > t.end) return false;
  if (iso === t.d) return true;
  const rep = t.rep || "none";
  if (rep === "none") return false;
  const a = isoParts(t.d), b = isoParts(iso);
  if (rep === "daily") return true;
  if (rep === "everyN") { const diff = Math.round((Date.UTC(b.y, b.m - 1, b.d) - Date.UTC(a.y, a.m - 1, a.d)) / 86400000); return diff % Math.max(1, +t.ev || 1) === 0; }
  if (rep === "weekly") return isoDow(iso) === isoDow(t.d);
  if (rep === "monthly") return b.d === a.d;
  if (rep === "yearly") return b.d === a.d && b.m === a.m;
  return false;
}

// Devuelve la lista de mails que corresponde mandar AHORA (sin tocar nada): [{ key, to:[...], subject, html, text }]
function computeDue(ag, enviados, nowMs) {
  const out = [];
  const n = nowArg(nowMs);
  const users = (ag && ag.u) || {};
  for (const uk of Object.keys(users)) {
    const u = users[uk] || {};
    const to = (u.mails || []).filter((m) => m && m.on !== false && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(m.a || "").trim())).map((m) => String(m.a).trim());
    if (!to.length) continue;
    const tasks = (u.tasks || []).filter((t) => t && t.id);
    for (const t of tasks) {
      if (!t.mail || !t.mail.on) continue;
      const at = hmToMin(t.mail.h) != null ? hmToMin(t.mail.h) : hmToMin(t.h) != null ? hmToMin(t.h) : 8 * 60;
      const ld = Math.max(0, Math.min(7, +t.mail.ld || 0)), occ = addDaysIso(n.iso, ld); // «N días antes»: se manda N días antes de la fecha de la tarea
      if (!occursOn(t, occ)) continue;
      if (t.dn && t.dn[occ]) continue;
      if (n.min < at || n.min - at > MAX_ATRASO_MIN) continue;
      const key = "t|" + uk + "|" + t.id + "|" + occ + "|" + n.iso;
      if (enviados[key]) continue;
      const tp = TIPOS[t.tipo] || TIPOS.recordatorio;
      out.push({ key, to, subject: tp.emoji + " " + tp.lbl + ": " + (t.t || "Tarea") + (ld ? " · " + (ld === 1 ? "mañana" : "en " + ld + " días") : "") + (t.h ? " · " + t.h + " hs" : ""), html: taskHtml(t, tp, occ), text: tp.lbl + ": " + (t.t || "") + (t.h ? " (" + t.h + " hs)" : "") + (t.n ? "\n" + t.n : "") + (t.tmOn && Array.isArray(t.tm) && t.tm.length ? "\nTemario:\n" + t.tm.map((x, i) => (i + 1) + ". " + (x.x || "")).join("\n") : "") + "\n" + fmtFecha(occ) });
    }
    if (u.resumen && u.resumen.on) {
      const at = hmToMin(u.resumen.h) != null ? hmToMin(u.resumen.h) : 8 * 60;
      const key = "r|" + uk + "|" + n.iso;
      if (n.min >= at && n.min - at <= MAX_ATRASO_MIN && !enviados[key]) {
        const hoy = tasks.filter((t) => occursOn(t, n.iso) && !(t.dn && t.dn[n.iso])).sort((a, b) => String(a.h || "99:99").localeCompare(String(b.h || "99:99")));
        if (hoy.length) out.push({ key, to, subject: "📅 Tu agenda de hoy · " + fmtFecha(n.iso), html: resumenHtml(hoy, n.iso), text: "Tu agenda de hoy (" + fmtFecha(n.iso) + "):\n" + hoy.map((t) => "- " + (t.h ? t.h + " " : "") + t.t).join("\n") });
      }
    }
  }
  return out;
}

function shell(color, emojiTitle, inner) {
  return `<div style="font-family:Helvetica,Arial,sans-serif;background:#f4f1ea;padding:28px 14px">
  <div style="max-width:520px;margin:0 auto;background:#ffffff;border-radius:18px;overflow:hidden;box-shadow:0 10px 30px rgba(0,0,0,.08)">
    <div style="background:${color};padding:22px 24px;color:#fff;font-weight:800;font-size:19px">${emojiTitle}</div>
    <div style="padding:22px 24px;color:#1f2937;font-size:15px;line-height:1.55">${inner}</div>
    <div style="background:#f4f1ea;padding:14px 24px;text-align:center;font-size:11px;color:#9ca3af">Hotel Copahue Junín S.R.L. -- Agenda del sistema de limpiezas</div>
  </div></div>`;
}
function taskHtml(t, tp, iso) {
  const inner = `<div style="font-size:20px;font-weight:800;margin:0 0 6px">${escapeHtml(t.t || "Tarea")}</div>
    <div style="color:#6b7280;font-size:13px;margin-bottom:12px">${escapeHtml(fmtFecha(iso))}${t.h ? " · " + escapeHtml(t.h) + " hs" : ""}${t.p ? " · " + escapeHtml(t.p) : ""}</div>
    ${t.n ? `<div style="background:#f9fafb;border-left:4px solid ${tp.color};padding:10px 14px;border-radius:8px;white-space:pre-wrap">${escapeHtml(t.n)}</div>` : ""}
    ${t.tmOn && Array.isArray(t.tm) && t.tm.length ? `<div style="margin-top:14px;font-weight:800;font-size:14px">Temario</div><ol style="margin:6px 0 0;padding-left:22px">${t.tm.map((x) => `<li style="margin:3px 0">${escapeHtml(x.x || "")}</li>`).join("")}</ol>` : ""}`;
  return shell(tp.color, tp.emoji + " " + tp.lbl, inner);
}
function resumenHtml(list, iso) {
  const rows = list.map((t) => { const tp = TIPOS[t.tipo] || TIPOS.recordatorio; return `<tr><td style="padding:7px 10px 7px 0;color:#6b7280;white-space:nowrap;font-size:13px">${escapeHtml(t.h || "--:--")}</td><td style="padding:7px 0;border-bottom:1px solid #eee">${tp.emoji} <strong>${escapeHtml(t.t || "")}</strong>${t.p ? ` <span style="color:#9ca3af;font-size:12px">· ${escapeHtml(t.p)}</span>` : ""}</td></tr>`; }).join("");
  return shell("#14392a", "📅 Tu agenda de hoy", `<div style="color:#6b7280;font-size:13px;margin-bottom:10px">${escapeHtml(fmtFecha(iso))}</div><table style="border-collapse:collapse;width:100%">${rows}</table>`);
}

async function writeEnviados(projectId, accessToken, enviados) {
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/estado/ch_agendaenviados`;
  const body = { fields: { v: { stringValue: JSON.stringify(enviados) }, t: { integerValue: String(Date.now()) } } };
  const resp = await fetch(url, { method: "PATCH", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!resp.ok) console.warn("No se pudo guardar ch_agendaenviados:", await resp.text().catch(() => ""));
  return resp.ok;
}

async function sendMail(resendKey, m) {
  const resp = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: "Hotel Copahue <informes@hotelcopahue.com>", to: m.to, subject: m.subject, text: m.text, html: m.html }),
  });
  return resp.ok;
}

exports.computeDue = computeDue;
exports.occursOn = occursOn;
exports.nowArg = nowArg;

exports.handler = async () => {
  try {
    const projectId = process.env.FIREBASE_PROJECT_ID || "limpiezas-e3e75";
    const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
    const privateKey = unescapePrivateKey(process.env.FIREBASE_PRIVATE_KEY);
    const resendKey = process.env.RESEND_API_KEY;
    if (!clientEmail || !privateKey) return { statusCode: 200, body: "sin configurar (faltan credenciales de Firebase)" };
    if (!resendKey) return { statusCode: 200, body: "sin configurar (falta RESEND_API_KEY)" };

    const accessToken = await getAccessToken(clientEmail, privateKey);
    const [ag, enviados0] = await Promise.all([
      readEstadoKey(projectId, accessToken, "ch_agenda", {}),
      readEstadoKey(projectId, accessToken, "ch_agendaenviados", {}),
    ]);
    const now = Date.now();
    const enviados = { ...enviados0 };
    const due = computeDue(ag, enviados, now);
    let ok = 0;
    for (const m of due) {
      // se marca ANTES de enviar el resultado: si Resend responde ok queda registrado; si falla, se reintenta en la próxima corrida (dentro de la ventana de 3 hs)
      if (await sendMail(resendKey, m)) { enviados[m.key] = now; ok++; }
    }
    // limpieza: se olvidan los registros de más de 10 días
    let podado = false;
    for (const k of Object.keys(enviados)) { if (now - Number(enviados[k]) > 10 * 86400000) { delete enviados[k]; podado = true; } }
    if (ok || podado) await writeEnviados(projectId, accessToken, enviados);
    return { statusCode: 200, body: JSON.stringify({ ok: true, pendientes: due.length, enviados: ok }) };
  } catch (err) {
    console.error("send-agenda-emails error:", err);
    return { statusCode: 200, body: "error: " + String(err && err.message || err) };
  }
};
