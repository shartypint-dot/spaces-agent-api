// Spaces Agent sign-in API on Cloudflare Workers (free). Email codes (OTP) sent through Brevo.
// Bindings / variables: CODES (KV), BREVO_API_KEY (secret), SESSION_SECRET (secret),
// MAIL_FROM, MAIL_FROM_NAME, PUBLIC_URL, ALLOWED_ORIGINS (optional).
const CODE_MINUTES = 10, MAX_TRIES = 5, RESEND_SECONDS = 30, PER_EMAIL_HOUR = 5, PER_IP_HOUR = 20, TOKEN_DAYS = 30;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const enc = new TextEncoder();

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
async function hmac(secret, s) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(s)));
}
const safeEq = (a, b) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
};
const b64u = (str) => {
  let bin = '';
  for (const b of enc.encode(str)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const unb64u = (s) => {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
};

async function signToken(env, email) {
  const exp = Date.now() + TOKEN_DAYS * 86400000;
  const body = b64u(JSON.stringify({ e: email, x: exp }));
  return { token: `${body}.${await hmac(env.SESSION_SECRET, body)}`, exp };
}
async function readToken(env, t) {
  if (typeof t !== 'string') return null;
  const [body, sig] = t.split('.');
  if (!body || !sig || !safeEq(sig, await hmac(env.SESSION_SECRET, body))) return null;
  try {
    const p = JSON.parse(unb64u(body));
    return p.x > Date.now() ? p : null;
  } catch (_) {
    return null;
  }
}

function allowedSet(env) {
  return new Set(
    [env.PUBLIC_URL, 'http://localhost:8080', 'http://127.0.0.1:8080', 'http://localhost:7860', ...(env.ALLOWED_ORIGINS || '').split(',')]
      .map((s) => (s || '').trim().replace(/\/+$/, ''))
      .filter(Boolean)
  );
}
function respond(env, req, status, obj) {
  const h = { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
  const origin = req.headers.get('origin');
  if (origin && allowedSet(env).has(origin)) {
    h['access-control-allow-origin'] = origin;
    h['vary'] = 'Origin';
  }
  return new Response(JSON.stringify(obj), { status, headers: h });
}

async function sendMail(env, to, code, link) {
  const publicUrl = (env.PUBLIC_URL || '').replace(/\/+$/, '');
  const logo = publicUrl ? `<img src="${publicUrl}/login_hero.jpg" width="96" height="96" alt="" style="border-radius:24px;display:block;margin:0 auto 16px">` : '';
  const html = `<div style="background:#14100f;padding:32px 12px;font-family:Arial,Helvetica,sans-serif"><div style="max-width:420px;margin:0 auto;background:#241c1a;border-radius:24px;padding:28px;text-align:center;color:#f3e6e1">${logo}
<div style="font-size:22px;font-weight:bold">Spaces Agent</div><div style="color:#c9b8b2;margin:6px 0 20px">Your sign-in code</div>
<div style="font-size:36px;font-weight:bold;letter-spacing:10px;color:#ffb5a3">${code}</div>
<div style="color:#c9b8b2;font-size:13px;margin:10px 0 22px">It works once and expires in ${CODE_MINUTES} minutes.</div>
<a href="${link}" style="display:inline-block;background:#ffb5a3;color:#3a1209;text-decoration:none;font-weight:bold;padding:13px 28px;border-radius:24px">Open Spaces Agent</a>
<div style="color:#8f807a;font-size:12px;margin-top:22px">If you did not ask for this, you can ignore this email.</div></div></div>`;
  if (!env.BREVO_API_KEY || !env.MAIL_FROM) throw new Error('Mail is not configured');
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': env.BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      sender: { name: env.MAIL_FROM_NAME || 'Spaces Agent', email: env.MAIL_FROM },
      to: [{ email: to }],
      subject: `${code} is your Spaces Agent code`,
      htmlContent: html,
      textContent: `Your Spaces Agent code is ${code}. It works once and expires in ${CODE_MINUTES} minutes.\nOr open: ${link}`,
    }),
  });
  if (!r.ok) throw new Error(`Brevo ${r.status}: ${(await r.text()).slice(0, 200)}`);
}

const recent = (arr, ms) => (arr || []).filter((t) => Date.now() - t < ms);

async function handle(req, env, route) {
  let b = {};
  try {
    const txt = await req.text();
    if (txt.length > 4096) throw new Error('big');
    b = txt ? JSON.parse(txt) : {};
  } catch (_) {
    return respond(env, req, 400, { error: 'Bad request.' });
  }
  const email = String(b.email || '').trim().toLowerCase();

  if (route === 'send-otp') {
    if (!EMAIL_RE.test(email) || email.length > 254) return respond(env, req, 400, { error: 'Please enter a valid email address.' });
    const ip = req.headers.get('cf-connecting-ip') || 'unknown';
    const ipKey = `i:${await hmac(env.SESSION_SECRET, ip)}`;
    const hits = recent(JSON.parse((await env.CODES.get(ipKey)) || '[]'), 3600000);
    if (hits.length >= PER_IP_HOUR) return respond(env, req, 429, { error: 'Too many requests. Try again later.' });
    const key = `c:${await hmac(env.SESSION_SECRET, email)}`;
    const rec = JSON.parse((await env.CODES.get(key)) || '{"sends":[],"sentAt":0}');
    const wait = Math.ceil((rec.sentAt + RESEND_SECONDS * 1000 - Date.now()) / 1000);
    if (wait > 0) return respond(env, req, 429, { error: `Please wait ${wait} seconds before asking for another code.` });
    rec.sends = recent(rec.sends, 3600000);
    if (rec.sends.length >= PER_EMAIL_HOUR) return respond(env, req, 429, { error: 'Too many codes for this email. Try again in an hour.' });
    const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
    const origin = String(b.origin || '').replace(/\/+$/, '');
    const base = allowedSet(env).has(origin) ? origin : (env.PUBLIC_URL || '').replace(/\/+$/, '');
    const link = `${base}/?e=${encodeURIComponent(email)}&c=${code}`;
    try {
      await sendMail(env, email, code, link);
    } catch (e) {
      console.error('mail failed:', e.message);
      return respond(env, req, 502, { error: 'Could not send the email. Please try again.' });
    }
    hits.push(Date.now());
    rec.sends.push(Date.now());
    await env.CODES.put(ipKey, JSON.stringify(hits), { expirationTtl: 3600 });
    await env.CODES.put(
      key,
      JSON.stringify({ hash: await hmac(env.SESSION_SECRET, `${email}:${code}`), exp: Date.now() + CODE_MINUTES * 60000, tries: 0, sentAt: Date.now(), sends: rec.sends }),
      { expirationTtl: 3600 }
    );
    return respond(env, req, 200, { ok: true });
  }

  if (route === 'verify-otp') {
    const code = String(b.code || '').trim();
    const key = `c:${await hmac(env.SESSION_SECRET, email)}`;
    const raw = await env.CODES.get(key);
    if (!raw) return respond(env, req, 400, { error: 'Please request a new code.' });
    const rec = JSON.parse(raw);
    if (!rec.hash || Date.now() > rec.exp) {
      await env.CODES.delete(key);
      return respond(env, req, 400, { error: 'This code has expired. Request a new one.' });
    }
    if (!/^\d{6}$/.test(code) || !safeEq(rec.hash, await hmac(env.SESSION_SECRET, `${email}:${code}`))) {
      rec.tries += 1;
      if (rec.tries >= MAX_TRIES) {
        await env.CODES.delete(key);
        return respond(env, req, 400, { error: 'Too many wrong tries. Request a new code.' });
      }
      await env.CODES.put(key, JSON.stringify(rec), { expirationTtl: 3600 });
      return respond(env, req, 400, { error: `Wrong code. ${MAX_TRIES - rec.tries} tries left.` });
    }
    await env.CODES.delete(key);
    const t = await signToken(env, email);
    return respond(env, req, 200, { token: t.token, exp: t.exp, email });
  }

  if (route === 'session') {
    const p = await readToken(env, b.token);
    return p ? respond(env, req, 200, { email: p.e }) : respond(env, req, 401, { error: 'Session ended.' });
  }
  return respond(env, req, 404, { error: 'Not found.' });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const m = /^\/api\/([a-z-]+)\/?$/.exec(url.pathname);
    if (!m) return new Response(JSON.stringify({ ok: true, service: 'spaces-agent-api' }), { headers: { 'content-type': 'application/json' } });
    if (!env.SESSION_SECRET || !env.CODES) return respond(env, req, 500, { error: 'Server is not configured yet.' });
    if (req.method === 'OPTIONS') {
      const h = { 'access-control-allow-methods': 'POST, OPTIONS', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' };
      const origin = req.headers.get('origin');
      if (origin && allowedSet(env).has(origin)) h['access-control-allow-origin'] = origin;
      return new Response(null, { status: 204, headers: h });
    }
    if (req.method !== 'POST') return respond(env, req, 405, { error: 'Method not allowed.' });
    try {
      return await handle(req, env, m[1]);
    } catch (e) {
      console.error('api error', e);
      return respond(env, req, 500, { error: 'Server error.' });
    }
  },
};
