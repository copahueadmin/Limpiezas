// (Tanda 105 / ítem 3, parte 3) Función serverless PROGRAMADA de Netlify: corre sola, sin que nadie
// tenga la app abierta (ver el schedule en netlify.toml). Revisa quién cumple años hoy (leyendo el
// personal directo de Firestore, que es la fuente de verdad que ya sincroniza sola entre todos los
// dispositivos) y le manda un mail de cumpleaños con estética prolija vía Resend, igual que ya se
// pidió que hiciera el efecto de globos + el mensaje atrasado dentro de la propia app (ver
// birthdayCheckOnLogin() en sistema_de_limpiezas.html) -- este archivo es la única pieza de esos 3
// puntos que necesitaba correr en un servidor en vez de en el navegador de quien inicia sesión.
// (Tanda 108 / ítem 2) El schedule en netlify.toml pasó de "una vez por día a las 00:01hs Argentina en
// punto" a "cada 15 minutos, todo el día" -- el scheduler de Netlify no garantiza el minuto exacto de
// disparo, así que un horario único corría el riesgo de atrasarse bastante (o directamente no
// disparar) sin que nadie lo notara. La función en sí NO cambió su lógica para esto: el chequeo de
// abajo (`enviadosNuevo[p.id] >= yToday`) ya evitaba mandar el mail 2 veces si se la llegaba a llamar
// más de una vez el mismo día -- eso es justamente lo que ahora se aprovecha para que, sin importar
// cuál de las corridas del día sea la que efectivamente ande bien, el mail salga una sola vez y lo más
// cerca posible de las 00:01hs.
//
// A DIFERENCIA de send-email.js (Tanda 26), esta función no la llama el sitio -- la dispara sola el
// scheduler de Netlify -- así que necesita SUS PROPIAS credenciales para poder leer Firestore (el
// navegador ya puede leerlo/escribirlo porque carga el SDK de Firebase con las reglas de seguridad
// del proyecto, pero un servidor no tiene ese contexto -- necesita autenticarse como una cuenta de
// servicio de Firebase, que si tiene permiso para leer/escribir sin pasar por esas reglas).
//
// PARA QUE FUNCIONE, además de RESEND_API_KEY (que ya tiene que estar configurada desde la Tanda 26),
// quien administre el hotel tiene que, UNA SOLA VEZ:
//   1. Ir a la consola de Firebase (https://console.firebase.google.com/) → abrir el proyecto
//      "limpiezas-e3e75" (el mismo que ya usa la app) → ⚙️ Configuración del proyecto → pestaña
//      "Cuentas de servicio" → botón "Generar nueva clave privada". Se descarga un archivo .json.
//   2. De ese archivo .json, copiar 2 valores a Netlify (Site settings → Environment variables):
//        FIREBASE_CLIENT_EMAIL = el valor del campo "client_email" del .json (tal cual, sin comillas)
//        FIREBASE_PRIVATE_KEY  = el valor del campo "private_key" del .json (el bloque que empieza con
//                                 "-----BEGIN PRIVATE KEY-----" -- Netlify permite pegar saltos de
//                                 línea reales en el valor de la variable; si el editor de Netlify no
//                                 los deja pegar así, se puede pegar todo en una sola línea reemplazando
//                                 cada salto de línea por la secuencia de 2 caracteres \n -- este
//                                 archivo ya contempla ambos casos, ver unescapePrivateKey() abajo).
//      NUNCA subir ese .json al repositorio de GitHub -- las claves van solo en Netlify.
//   3. (Opcional) Si en algún momento se migrara a otro proyecto de Firebase, cargar también
//      FIREBASE_PROJECT_ID con el nuevo project id -- mientras se siga usando "limpiezas-e3e75" (el
//      de siempre) no hace falta, ya queda como valor por defecto.
// Mientras falte alguna de estas variables, la función no rompe nada -- se guarda un aviso en los
// logs de Netlify (Functions → send-birthday-emails → registros) y no manda ningún mail, exactamente
// el mismo criterio ya usado en send-email.js cuando falta RESEND_API_KEY.
//
// No usa NINGUNA librería externa (ni firebase-admin, ni googleapis) -- solo `crypto` (viene con
// Node) y `fetch` (disponible desde Node 18, que es el runtime que usa Netlify Functions por
// default) -- así no hace falta ningún package.json ni paso de `npm install` para que esto se
// despliegue: arma a mano el JWT firmado de la cuenta de servicio, lo cambia por un token de acceso
// de Google, y llama directo a la API REST de Firestore.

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
// una vez en el mismo día (reintentos, disparo manual de prueba, etc.).
async function writeEnviados(projectId, accessToken, enviados) {
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/estado/ch_cumpleemailenviado`;
  const body = { fields: { v: { stringValue: JSON.stringify(enviados) }, t: { integerValue: String(Date.now()) } } };
  const resp = await fetch(url, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    console.warn("No se pudo guardar ch_cumpleemailenviado (no es grave, en el peor caso se reintenta el mail):", data);
  }
}

function escapeHtml(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// (Tanda 876) El mail NO lleva adjuntos: las imágenes van EN el cuerpo, publicadas en el propio sitio (carpeta /mail del
// deploy: cumple-1.jpg, cumple-2.jpg, cumple-3.jpg y logo-copahue.png) y enlazadas por URL. Así se ven directo al abrir el
// mail y no aparecen como archivos adjuntos. La dirección del sitio sale de la variable de entorno MAIL_IMG_BASE (opcional,
// por ejemplo https://mi-sitio.netlify.app) o, si no está, de las variables que Netlify completa solo (URL / DEPLOY_PRIME_URL).
function imgBase() {
  const b = process.env.MAIL_IMG_BASE || process.env.URL || process.env.DEPLOY_PRIME_URL || (process.env.SITE_NAME ? "https://" + process.env.SITE_NAME + ".netlify.app" : "");
  return String(b).replace(/\/+$/, "");
}

// Varios modelos para no repetir nunca el mismo saludo: 3 diseños visuales x 7 textos. Cada persona arranca en un punto
// distinto (según su id) y, como el modelo se corre uno por año (y 3 y 7 no tienen divisores en común), la misma persona
// no recibe el mismo diseño ni el mismo texto dos años seguidos, y la combinación completa no se repite en 21 años.
const BANNERS = [
  { img: "cumple-1.jpg", color: "#6d28d9", bg: "#f6eef3", glow: "rgba(109,40,217,.14)", sep: "#ec4899,#fbbf24", close: "#9a1b5a" },
  { img: "cumple-2.jpg", color: "#4338ca", bg: "#eef0fb", glow: "rgba(67,56,202,.14)", sep: "#6366f1,#f472b6", close: "#4338ca" },
  { img: "cumple-3.jpg", color: "#9a1b5a", bg: "#fbeff1", glow: "rgba(154,27,90,.14)", sep: "#f0508f,#ffb05a", close: "#9a1b5a" },
];
// Cada texto: [titulo, edad con número, edad sin número, párrafo 1, párrafo 2]
const TEXTOS = [
  ["¡Feliz cumpleaños, {n}!", "Hoy cumplís <strong>{e} años</strong> y empieza un nuevo año de tu vida.", "Hoy empieza un nuevo año de tu vida.",
   "Te deseamos que sea un año lleno de salud, de alegría y de momentos que quieras guardar para siempre. Que cada proyecto que te propongas encuentre su camino y que nunca te falten motivos para sonreír.",
   "Que este nuevo año de vida te traiga paz, buenos momentos y todos tus sueños cumplidos."],
  ["¡Hoy brillás vos, {n}!", "Hoy cumplís <strong>{e} años</strong> y el equipo entero quiere festejarlo con vos.", "Hoy es tu día y el equipo entero quiere festejarlo con vos.",
   "Ojalá este nuevo año te sorprenda con cosas lindas, con gente querida cerca y con tiempo para hacer lo que más te gusta.",
   "Que la pases hermoso hoy y que cada día del año que empieza tenga un poquito de esta fiesta."],
  ["¡Felicidades, {n}!", "Cumplís <strong>{e} años</strong> y estrenás un año nuevo de vida.", "Estrenás un año nuevo de vida.",
   "Te deseamos mucha salud, mucho amor y la tranquilidad de saber que sos una persona muy querida en este equipo.",
   "Que todo lo que soñás para este año se vaya haciendo realidad, paso a paso."],
  ["¡Que lo disfrutes, {n}!", "Hoy sumás <strong>{e} años</strong> de historias y empezás un capítulo nuevo.", "Hoy empezás un capítulo nuevo de tu historia.",
   "Que este año te regale días tranquilos, buenas noticias, risas de las que duelen la panza y abrazos de los que valen.",
   "Hoy te toca a vos: disfrutalo, te lo merecés."],
  ["¡Un día para celebrarte, {n}!", "Hoy cumplís <strong>{e} años</strong> y es un gran momento para mirar todo lo que lograste.", "Hoy es un gran momento para mirar todo lo que lograste.",
   "Te deseamos un año con metas cumplidas, con proyectos que te entusiasmen y con la alegría de compartirlos con quienes querés.",
   "Gracias por tu esfuerzo y por tu forma de ser: hacés mejor cada día de este hotel."],
  ["¡Feliz día, {n}!", "Hoy cumplís <strong>{e} años</strong>: que sean el comienzo de un año inolvidable.", "Que este sea el comienzo de un año inolvidable.",
   "Que no te falten la salud, los buenos momentos ni las ganas de seguir creciendo. Que cada mañana de este nuevo año de vida te encuentre con una sonrisa.",
   "Esperamos que hoy te mimen mucho y que te sientas tan querido como lo sos."],
  ["¡Muchas felicidades, {n}!", "Hoy cumplís <strong>{e} años</strong> y empieza un año lleno de posibilidades.", "Hoy empieza un año lleno de posibilidades.",
   "Te deseamos que cada sueño que tenés en mente vaya encontrando su lugar, que la alegría te acompañe a todos lados y que la vida te siga sorprendiendo para bien.",
   "Que tengas un año luminoso, tranquilo y lleno de cosas lindas."],
];
function hashId(str) {
  let h = 0;
  const t = String(str || "");
  for (let i = 0; i < t.length; i++) h = (h * 31 + t.charCodeAt(i)) >>> 0;
  return h;
}

async function sendBirthdayEmail(resendKey, to, nombreCorto, edad, personId, anio) {
  const nombreSeguro = escapeHtml(nombreCorto);
  const h = hashId(personId);
  const anioN = Number(anio) || new Date().getFullYear();
  const bn = BANNERS[(h + anioN) % BANNERS.length];
  const tx = TEXTOS[(h + anioN) % TEXTOS.length];
  const base = imgBase();
  const edadHtml = edad && edad > 0 ? tx[1].replace("{e}", String(edad)) : tx[2];
  const titulo = tx[0].replace("{n}", nombreSeguro);
  const imgHero = base ? `<img src="${base}/mail/${bn.img}" alt="¡Feliz cumpleaños!" width="560" style="display:block;width:100%;max-width:560px;height:auto;border:0">` : "";
  const imgLogo = base ? `<div style="padding:6px 24px 26px;text-align:center"><img src="${base}/mail/logo-copahue.png" alt="Hotel Copahue Junín" width="170" style="display:inline-block;width:170px;max-width:60%;height:auto;border:0"></div>` : "";
  const html = `<div style="font-family:Helvetica,Arial,sans-serif;background:${bn.bg};padding:28px 12px">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:22px;overflow:hidden;box-shadow:0 12px 34px ${bn.glow}">
    ${imgHero}
    <div style="padding:30px 30px 8px;text-align:center">
      <div style="font-family:Georgia,'Times New Roman',serif;font-size:27px;line-height:1.25;font-weight:700;color:${bn.color}">${titulo}</div>
      <div style="width:64px;height:3px;border-radius:3px;background:linear-gradient(90deg,${bn.sep});margin:14px auto 0"></div>
    </div>
    <div style="padding:20px 34px 30px;color:#3b2f45;font-size:16px;line-height:1.65;text-align:center">
      <p style="margin:0 0 14px">${edadHtml}</p>
      <p style="margin:0 0 14px">${tx[3]}</p>
      <p style="margin:0 0 14px">${tx[4]}</p>
      <p style="margin:22px 0 0;font-family:Georgia,'Times New Roman',serif;font-size:19px;font-style:italic;color:${bn.close}">Gracias por ser parte del equipo Copahue <span style="font-style:normal;color:#e11d48">&#10084;&#65039;</span></p>
    </div>
    ${imgLogo}
    <div style="background:#faf3f7;padding:14px 24px;text-align:center;font-size:11px;color:#a08ca0">Hotel Copahue Junín S.R.L.</div>
  </div>
</div>`;
  const text = `${titulo.replace(/&[a-z]+;/g, "")} ${(edad && edad > 0 ? tx[1].replace("{e}", String(edad)) : tx[2]).replace(/<[^>]+>/g, "")} ${tx[3]} ${tx[4]} Gracias por ser parte del equipo Copahue ❤️`;
  const resp = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "Hotel Copahue <informes@hotelcopahue.com>",
      to: [to],
      subject: `¡Feliz cumpleaños, ${nombreCorto}!`,
      text,
      html,
    }),
  });
  if (!resp.ok) { try { console.warn("Resend rechazó el mail de cumpleaños:", await resp.text()); } catch (e) {} }
  return resp.ok;
}

exports.handler = async () => {
  try {
    const projectId = process.env.FIREBASE_PROJECT_ID || "limpiezas-e3e75";
    const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
    const privateKey = unescapePrivateKey(process.env.FIREBASE_PRIVATE_KEY);
    const resendKey = process.env.RESEND_API_KEY;

    if (!clientEmail || !privateKey) {
      console.warn("send-birthday-emails: faltan FIREBASE_CLIENT_EMAIL/FIREBASE_PRIVATE_KEY -- ver instrucciones al principio de este archivo.");
      return { statusCode: 200, body: "sin configurar (faltan credenciales de Firebase)" };
    }
    if (!resendKey) {
      console.warn("send-birthday-emails: falta RESEND_API_KEY.");
      return { statusCode: 200, body: "sin configurar (falta RESEND_API_KEY)" };
    }

    const accessToken = await getAccessToken(clientEmail, privateKey);
    const [users, mu, fichas, enviados] = await Promise.all([
      readEstadoKey(projectId, accessToken, "ch_users", []),
      readEstadoKey(projectId, accessToken, "ch_mu", []),
      readEstadoKey(projectId, accessToken, "ch_personalfichas", {}),
      readEstadoKey(projectId, accessToken, "ch_cumpleemailenviado", {}),
    ]);

    // Hora de Argentina (UTC-3 fijo, sin horario de verano) para decidir qué día es "hoy" -- el
    // servidor de Netlify corre en UTC.
    const nowArg = new Date(Date.now() - 3 * 60 * 60 * 1000);
    const yToday = nowArg.getUTCFullYear(), mToday = nowArg.getUTCMonth() + 1, dToday = nowArg.getUTCDate();

    // (Tanda 109) Se suma "apodo" acá -- antes esta función ni lo leía, así que el mail siempre saludaba
    // por la primera palabra del nombre completo. Ver el comentario junto a nombreCorto más abajo.
    const personal = [...(mu || []).map((m) => ({ id: m.id, nombre: m.nombre, apodo: m.apodo || "" })), ...(users || []).map((u) => ({ id: u.id, nombre: u.nombre, apodo: u.apodo || "" }))];

    const enviadosNuevo = { ...enviados };
    const resultados = [];
    for (const p of personal) {
      const ficha = fichas && fichas[p.id];
      const destino = ficha ? String(ficha.emailPersonal || ficha.email || "").trim() : ""; // el saludo va al correo PERSONAL; si no tiene, al laboral
      if (!ficha || !ficha.nacimiento || !destino) continue;
      const partes = String(ficha.nacimiento).split("-");
      if (partes.length !== 3) continue;
      const bYear = parseInt(partes[0], 10), bMonth = parseInt(partes[1], 10), bDay = parseInt(partes[2], 10);
      if (!bYear || !bMonth || !bDay) continue;
      if (bMonth !== mToday || bDay !== dToday) continue;
      if ((enviadosNuevo[p.id] || 0) >= yToday) continue; // ya se le mandó el mail este año
      const edad = yToday - bYear;
      // (Tanda 109) El mail ahora saluda por el APODO si la persona tiene uno cargado (igual que el
      // saludo/efecto de globos dentro de la propia app, ver birthdayCheckOnLogin() en
      // sistema_de_limpiezas.html) -- se usa tal cual, sin partirlo por espacio (un apodo compuesto
      // como "El Colo" no debería quedar truncado a "El"). Sin apodo, se sigue usando la primera
      // palabra del nombre completo, como ya se hacía.
      const apodo = (p.apodo || "").trim();
      const nombreCorto = apodo || (p.nombre || "").trim().split(" ")[0] || p.nombre || "";
      const ok = await sendBirthdayEmail(resendKey, destino, nombreCorto, edad > 0 ? edad : null, p.id, yToday);
      resultados.push({ id: p.id, email: destino, enviado: ok });
      if (ok) enviadosNuevo[p.id] = yToday;
    }

    if (resultados.some((r) => r.enviado)) {
      await writeEnviados(projectId, accessToken, enviadosNuevo);
    }

    return {
      statusCode: 200,
      body: JSON.stringify({ ok: true, personalRevisado: personal.length, mailsEnviados: resultados.filter((r) => r.enviado).length, resultados }),
    };
  } catch (err) {
    console.error("send-birthday-emails error:", err);
    return { statusCode: 500, body: JSON.stringify({ error: String(err && err.message || err) }) };
  }
};
