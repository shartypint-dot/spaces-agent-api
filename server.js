'use strict';
// Spaces Agent sign-in API: sends email codes (OTP) through Brevo and checks them. No npm packages needed.
// Environment variables (Render > Environment):
//   BREVO_API_KEY   (secret)  key from brevo.com > SMTP & API. If empty, codes are printed in the log (dev mode).
//   MAIL_FROM                 sender email verified in Brevo (Senders)
//   MAIL_FROM_NAME            default "Spaces Agent"
//   PUBLIC_URL                address of the web app, for example https://shartypint-spaces-agent.hf.space (used for the link and logo in the email)
//   SESSION_SECRET  (secret)  any long random text; signs login tokens
//   ALLOWED_ORIGINS           optional, extra comma separated origins that may call /api
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = Number(process.env.PORT) || 7860;
const WEB_DIR = process.env.WEB_DIR || (fs.existsSync(path.join(__dirname, 'web')) ? path.join(__dirname, 'web') : path.join(__dirname, '..', 'build', 'web'));
const BREVO_KEY = process.env.BREVO_API_KEY || '';
const MAIL_FROM = process.env.MAIL_FROM || '';
const MAIL_FROM_NAME = process.env.MAIL_FROM_NAME || 'Spaces Agent';
const PUBLIC_URL = (process.env.PUBLIC_URL || '').replace(/\/+$/, '');
let SECRET = process.env.SESSION_SECRET || '';
if (!SECRET) {
  SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('[auth] SESSION_SECRET is not set. Logins will reset every time the server restarts.');
}
const ALLOWED = new Set(
  [PUBLIC_URL, 'http://localhost:8080', 'http://127.0.0.1:8080', 'http://localhost:7860', ...(process.env.ALLOWED_ORIGINS || '').split(',')]
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean)
);

const CODE_MINUTES = 10, MAX_TRIES = 5, RESEND_SECONDS = 30, PER_EMAIL_HOUR = 5, PER_IP_HOUR = 20, TOKEN_DAYS = 30;
const codes = new Map(); // email -> { hash, exp, tries, sentAt, sends: [ms] }
const ipHits = new Map(); // ip -> [ms]

const hmac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const b64u = (b) => Buffer.from(b).toString('base64url');
const safeEq = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function signToken(email) {
  const exp = Date.now() + TOKEN_DAYS * 86400000;
  const body = b64u(JSON.stringify({ e: email, x: exp }));
  return { token: `${body}.${hmac(body)}`, exp };
}
function readToken(t) {
  if (typeof t !== 'string') return null;
  const [body, sig] = t.split('.');
  if (!body || !sig || !safeEq(sig, hmac(body))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.x > Date.now() ? p : null;
  } catch (_) {
    return null;
  }
}

function sendMail(to, code, link) {
  const logo = PUBLIC_URL ? `<img src="${PUBLIC_URL}/login_hero.jpg" width="96" height="96" alt="" style="border-radius:24px;display:block;margin:0 auto 16px">` : '';
  const html = `<div style="background:#14100f;padding:32px 12px;font-family:Arial,Helvetica,sans-serif"><div style="max-width:420px;margin:0 auto;background:#241c1a;border-radius:24px;padding:28px;text-align:center;color:#f3e6e1">${logo}
<div style="font-size:22px;font-weight:bold">Spaces Agent</div><div style="color:#c9b8b2;margin:6px 0 20px">Your sign-in code</div>
<div style="font-size:36px;font-weight:bold;letter-spacing:10px;color:#ffb5a3">${code}</div>
<div style="color:#c9b8b2;font-size:13px;margin:10px 0 22px">It works once and expires in ${CODE_MINUTES} minutes.</div>
<a href="${link}" style="display:inline-block;background:#ffb5a3;color:#3a1209;text-decoration:none;font-weight:bold;padding:13px 28px;border-radius:24px">Open Spaces Agent</a>
<div style="color:#8f807a;font-size:12px;margin-top:22px">If you did not ask for this, you can ignore this email.</div></div></div>`;
  if (!BREVO_KEY || !MAIL_FROM) {
    console.log(`\n[auth] DEV MODE (no BREVO_API_KEY / MAIL_FROM). Code for ${to}: ${code}\n[auth] link: ${link}\n`);
    return Promise.resolve();
  }
  const payload = JSON.stringify({
    sender: { name: MAIL_FROM_NAME, email: MAIL_FROM },
    to: [{ email: to }],
    subject: `${code} is your Spaces Agent code`,
    htmlContent: html,
    textContent: `Your Spaces Agent code is ${code}. It works once and expires in ${CODE_MINUTES} minutes.\nOr open: ${link}`,
  });
  return new Promise((resolve, reject) => {
    const r = https.request(
      { hostname: 'api.brevo.com', path: '/v3/smtp/email', method: 'POST', headers: { 'api-key': BREVO_KEY, 'content-type': 'application/json', accept: 'application/json', 'content-length': Buffer.byteLength(payload) } },
      (res) => {
        let d = '';
        res.on('data', (c) => (d += c));
        res.on('end', () => (res.statusCode >= 200 && res.statusCode < 300 ? resolve() : reject(new Error(`Brevo ${res.statusCode}: ${d.slice(0, 200)}`))));
      }
    );
    r.on('error', reject);
    r.setTimeout(15000, () => r.destroy(new Error('Brevo timeout')));
    r.end(payload);
  });
}

function json(res, status, obj, origin) {
  const h = { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
  if (origin && ALLOWED.has(origin)) {
    h['access-control-allow-origin'] = origin;
    h['vary'] = 'Origin';
  }
  res.writeHead(status, h);
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let d = '';
    req.on('data', (c) => {
      d += c;
      if (d.length > 4096) {
        reject(new Error('too big'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(d ? JSON.parse(d) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}
const clientIp = (req) => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const recent = (arr, ms) => arr.filter((t) => Date.now() - t < ms);

async function api(req, res, route) {
  const origin = req.headers.origin;
  if (req.method === 'OPTIONS') {
    const h = { 'access-control-allow-methods': 'POST, OPTIONS', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' };
    if (origin && ALLOWED.has(origin)) h['access-control-allow-origin'] = origin;
    res.writeHead(204, h);
    return res.end();
  }
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed.' }, origin);
  let b;
  try {
    b = await readBody(req);
  } catch (_) {
    return json(res, 400, { error: 'Bad request.' }, origin);
  }
  const email = String(b.email || '').trim().toLowerCase();

  if (route === 'send-otp') {
    if (!EMAIL_RE.test(email) || email.length > 254) return json(res, 400, { error: 'Please enter a valid email address.' }, origin);
    const ip = clientIp(req);
    const hits = recent(ipHits.get(ip) || [], 3600000);
    if (hits.length >= PER_IP_HOUR) return json(res, 429, { error: 'Too many requests. Try again later.' }, origin);
    const rec = codes.get(email) || { sends: [], sentAt: 0 };
    const wait = Math.ceil((rec.sentAt + RESEND_SECONDS * 1000 - Date.now()) / 1000);
    if (wait > 0) return json(res, 429, { error: `Please wait ${wait} seconds before asking for another code.` }, origin);
    rec.sends = recent(rec.sends, 3600000);
    if (rec.sends.length >= PER_EMAIL_HOUR) return json(res, 429, { error: 'Too many codes for this email. Try again in an hour.' }, origin);
    const code = String(crypto.randomInt(100000, 1000000));
    const base = ALLOWED.has(String(b.origin || '').replace(/\/+$/, '')) ? String(b.origin).replace(/\/+$/, '') : PUBLIC_URL || `https://${req.headers.host}`;
    const link = `${base}/?e=${encodeURIComponent(email)}&c=${code}`;
    try {
      await sendMail(email, code, link);
    } catch (e) {
      console.error('[auth] mail failed:', e.message);
      return json(res, 502, { error: 'Could not send the email. Please try again.' }, origin);
    }
    hits.push(Date.now());
    ipHits.set(ip, hits);
    rec.sends.push(Date.now());
    codes.set(email, { hash: hmac(`${email}:${code}`), exp: Date.now() + CODE_MINUTES * 60000, tries: 0, sentAt: Date.now(), sends: rec.sends });
    return json(res, 200, { ok: true }, origin);
  }

  if (route === 'verify-otp') {
    const code = String(b.code || '').trim();
    const rec = codes.get(email);
    if (!rec) return json(res, 400, { error: 'Please request a new code.' }, origin);
    if (Date.now() > rec.exp) {
      codes.delete(email);
      return json(res, 400, { error: 'This code has expired. Request a new one.' }, origin);
    }
    if (!/^\d{6}$/.test(code) || !safeEq(rec.hash, hmac(`${email}:${code}`))) {
      rec.tries += 1;
      if (rec.tries >= MAX_TRIES) {
        codes.delete(email);
        return json(res, 400, { error: 'Too many wrong tries. Request a new code.' }, origin);
      }
      return json(res, 400, { error: `Wrong code. ${MAX_TRIES - rec.tries} tries left.` }, origin);
    }
    codes.delete(email);
    const t = signToken(email);
    return json(res, 200, { token: t.token, exp: t.exp, email }, origin);
  }

  if (route === 'session') {
    const p = readToken(b.token);
    return p ? json(res, 200, { email: p.e }, origin) : json(res, 401, { error: 'Session ended.' }, origin);
  }
  return json(res, 404, { error: 'Not found.' }, origin);
}

// ---------- static files (the Flutter web build). Only used when a build sits next to the server ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.json': 'application/json', '.wasm': 'application/wasm', '.css': 'text/css', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.woff': 'font/woff', '.ttf': 'font/ttf', '.otf': 'font/otf', '.txt': 'text/plain; charset=utf-8', '.map': 'application/json' };
const GZ = new Set(['.html', '.js', '.mjs', '.json', '.wasm', '.css', '.svg', '.txt', '.ttf', '.otf']);
const gzCache = new Map();

function serve(req, res) {
  if (!fs.existsSync(path.join(WEB_DIR, 'index.html'))) {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, service: 'spaces-agent-api' }));
  }
  let rel = decodeURIComponent((req.url || '/').split('?')[0]);
  let file = path.normalize(path.join(WEB_DIR, rel));
  if (!file.startsWith(WEB_DIR)) {
    res.writeHead(403);
    return res.end();
  }
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) file = path.join(WEB_DIR, 'index.html'); // single page app
  const ext = path.extname(file).toLowerCase();
  const h = { 'content-type': MIME[ext] || 'application/octet-stream', 'x-content-type-options': 'nosniff' };
  h['cache-control'] = file.endsWith('index.html') || file.endsWith('flutter_service_worker.js') || file.endsWith('version.json') ? 'no-cache' : 'public, max-age=3600';
  let data;
  try {
    data = fs.readFileSync(file);
  } catch (_) {
    res.writeHead(404);
    return res.end();
  }
  if (GZ.has(ext) && /\bgzip\b/.test(req.headers['accept-encoding'] || '') && data.length > 1024) {
    let z = gzCache.get(file);
    if (!z || z.len !== data.length) {
      z = { len: data.length, buf: zlib.gzipSync(data, { level: 6 }) };
      gzCache.set(file, z);
    }
    h['content-encoding'] = 'gzip';
    h['vary'] = 'Accept-Encoding';
    res.writeHead(200, h);
    return res.end(z.buf);
  }
  res.writeHead(200, h);
  res.end(data);
}

http
  .createServer((req, res) => {
    const m = /^\/api\/([a-z-]+)\/?(\?.*)?$/.exec(req.url || '');
    if (m) return api(req, res, m[1]).catch((e) => {
      console.error('[api]', e);
      json(res, 500, { error: 'Server error.' }, req.headers.origin);
    });
    serve(req, res);
  })
  .listen(PORT, () => console.log(`Spaces Agent server on http://localhost:${PORT} (web: ${WEB_DIR}, mail: ${BREVO_KEY && MAIL_FROM ? 'Brevo' : 'DEV console'})`));

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of codes) if (now > v.exp + 3600000) codes.delete(k);
  for (const [k, v] of ipHits) if (!recent(v, 3600000).length) ipHits.delete(k);
}, 600000).unref();
