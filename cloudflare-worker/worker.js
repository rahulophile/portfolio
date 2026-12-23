'use strict';

const ALLOWED_CATEGORIES = new Set([
    'Build logs',
    'General',
    'Lessons',
    'News',
    'Tools',
    'Tutorials',
]);

// ---------- Crypto Helpers (Web Crypto API) ----------
function toHex(buf) {
    return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
}

function fromHex(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
}

function randomHex(byteLen = 16) {
    const arr = new Uint8Array(byteLen);
    crypto.getRandomValues(arr);
    return toHex(arr);
}

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

async function hashPassword(password, saltHex) {
    const salt = saltHex || randomHex(16);
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: fromHex(salt), iterations: 100000, hash: 'SHA-256' },
        keyMaterial,
        256
    );
    return { salt, hash: toHex(bits) };
}

async function verifyPassword(password, salt, expectedHash) {
    const { hash } = await hashPassword(password, salt);
    return timingSafeEqualStr(hash, expectedHash);
}

async function sha256(value) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(value)));
    return toHex(buf);
}

async function hmacSign(message, secret) {
    const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
    return btoa(String.fromCharCode(...new Uint8Array(sig)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

async function signSession(payloadObj, secret) {
    const json = JSON.stringify(payloadObj);
    const payload = btoa(unescape(encodeURIComponent(json)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
    const sig = await hmacSign(payload, secret);
    return `${payload}.${sig}`;
}

async function verifySession(token, secret) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    const [payload, sig] = token.split('.');
    const expected = await hmacSign(payload, secret);
    if (!timingSafeEqualStr(sig, expected)) return null;
    try {
        const b64 = payload.replace(/-/g, '+').replace(/_/g, '/');
        const data = JSON.parse(decodeURIComponent(escape(atob(b64))));
        if (!data.exp || Date.now() > data.exp) return null;
        return data;
    } catch {
        return null;
    }
}

// ---------- Supabase REST Helper ----------
async function supa(env, path, options = {}) {
    const base = env.SUPABASE_URL.replace(/\/rest\/v1\/?$/i, '').replace(/\/+$/, '');
    const url = `${base}/rest/v1/${path}`;
    const headers = {
        apikey: env.SUPABASE_SERVICE_ROLE_KEY,
        Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        'Content-Type': 'application/json',
        Prefer: options.prefer || 'return=representation',
        ...(options.headers || {}),
    };
    const res = await fetch(url, {
        method: options.method || 'GET',
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
        data = text ? JSON.parse(text) : null;
    } catch {
        data = text;
    }
    return { ok: res.ok, status: res.status, data };
}

// ---------- Persistent Rate Limiter (Supabase PostgreSQL) ----------
async function checkRateLimit(env, key, maxAttempts, windowMs) {
    const now = Date.now();
    const res = await supa(env, `rate_limits?key=eq.${encodeURIComponent(key)}&select=timestamps`);
    const row = Array.isArray(res.data) && res.data[0];
    const list = (row && Array.isArray(row.timestamps) ? row.timestamps : []).filter((ts) => now - ts < windowMs);

    if (list.length >= maxAttempts) {
        const retryAfterSeconds = Math.max(1, Math.ceil((windowMs - (now - list[0])) / 1000));
        return { allowed: false, retryAfterSeconds };
    }
    return { allowed: true, retryAfterSeconds: 0, list };
}

async function recordRateLimit(env, key, windowMs) {
    const now = Date.now();
    const res = await supa(env, `rate_limits?key=eq.${encodeURIComponent(key)}&select=timestamps`);
    const row = Array.isArray(res.data) && res.data[0];
    const list = (row && Array.isArray(row.timestamps) ? row.timestamps : []).filter((ts) => now - ts < windowMs);
    list.push(now);

    await supa(env, 'rate_limits', {
        method: 'POST',
        prefer: 'resolution=merge-duplicates',
        body: { key, timestamps: list, updated_at: new Date().toISOString() },
    });
}

async function clearRateLimit(env, key) {
    await supa(env, `rate_limits?key=eq.${encodeURIComponent(key)}`, { method: 'DELETE' });
}

// ---------- Admin Account Loader / Auto-Initializer ----------
async function getOrInitAdmin(env) {
    const targetEmail = String(env.ADMIN_EMAIL || 'rahultime2018@gmail.com').trim().toLowerCase();
    const res = await supa(env, `admin_users?email=eq.${encodeURIComponent(targetEmail)}&limit=1`);
    if (Array.isArray(res.data) && res.data[0]) {
        return res.data[0];
    }

    const initialPassword = env.INITIAL_ADMIN_PASSWORD || 'ChangeMeNow!123';
    const { salt, hash } = await hashPassword(initialPassword);
    const created = await supa(env, 'admin_users', {
        method: 'POST',
        body: {
            email: targetEmail,
            password_salt: salt,
            password_hash: hash,
            session_secret: randomHex(32),
            failed_attempts: 0,
            lock_until: 0,
        },
    });
    return Array.isArray(created.data) ? created.data[0] : created.data;
}

// ---------- Email Dispatch (Resend API) ----------
async function sendResetEmail(env, toEmail, otp) {
    if (!env.RESEND_API_KEY) {
        console.log(`[RESET OTP] ${toEmail} -> ${otp}`);
        return;
    }
    await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
            Authorization: `Bearer ${env.RESEND_API_KEY}`,
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            from: env.EMAIL_FROM || 'Rahulophile Admin <onboarding@resend.dev>',
            to: [toEmail],
            subject: 'Your Rahulophile Admin Password Reset Code',
            html: `<p>Your 6-digit password reset code is:</p>
                   <h2 style="letter-spacing:4px;">${otp}</h2>
                   <p>This code expires in <strong>10 minutes</strong> and allows at most 3 attempts.</p>
                   <p>If you did not request this, you can safely ignore this email.</p>`,
        }),
    });
}

// ---------- Helpers ----------
function corsHeaders(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = [env.ALLOWED_ORIGIN, 'https://rahulophile.in', 'https://www.rahulophile.in', 'https://rahulophile.netlify.app', 'http://localhost:8000', 'http://127.0.0.1:8000'].filter(Boolean);
    const allowOrigin = allowed.includes(origin) ? origin : (env.ALLOWED_ORIGIN || 'https://rahulophile.in');
    return {
        'Access-Control-Allow-Origin': allowOrigin,
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, X-CSRF-Token, Authorization',
        Vary: 'Origin',
    };
}

function jsonResp(req, env, status, data, extraHeaders = {}) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            ...corsHeaders(req, env),
            ...extraHeaders,
        },
    });
}

function parseCookies(req) {
    const header = req.headers.get('Cookie') || '';
    const out = {};
    for (const part of header.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
    return out;
}

function sanitizeSafeUrl(raw, allowRelative = false) {
    const val = String(raw || '').trim();
    if (!val) return '';
    if (allowRelative && !val.includes(':') && !val.startsWith('//')) return val;
    try {
        const parsed = new URL(val);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return val;
    } catch {}
    return '';
}

function sanitizeRichHtml(html) {
    return String(html || '')
        .replace(/<script[\s\S]*?>[\s\S]*?<\/script>/gi, '')
        .replace(/<style[\s\S]*?>[\s\S]*?<\/style>/gi, '')
        .replace(/<(object|embed|svg)[\s\S]*?>[\s\S]*?<\/\1>/gi, '')
        .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
        .replace(/(?:javascript|vbscript):/gi, '')
        .replace(/data:text\/html/gi, '')
        .replace(/<iframe(?![^>]*src=["']https:\/\/www\.youtube\.com\/embed\/)[^>]*>[\s\S]*?<\/iframe>/gi, '');
}

function slugify(text) {
    return String(text || '')
        .toLowerCase()
        .trim()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '') || ('post-' + Date.now());
}

function validatePasswordStrength(password) {
    if (typeof password !== 'string' || password.length < 10) {
        return 'Password must be at least 10 characters long.';
    }
    if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
        return 'Password must include uppercase, lowercase, number, and special character.';
    }
    return null;
}

function dbRowToPost(r) {
    return {
        id: r.id,
        slug: r.slug,
        title: r.title,
        excerpt: r.excerpt,
        content: r.content,
        contentHtml: r.content_html,
        keyPoints: r.key_points || [],
        sources: r.sources || [],
        faqs: r.faqs || [],
        readingTime: r.reading_time || 1,
        category: r.category,
        featuredImage: r.featured_image || '',
        featuredImageAlt: r.featured_image_alt || '',
        author: r.author || 'Rahul Raj',
        publishedAt: r.published_at,
        updatedAt: r.updated_at,
        url: r.url || '',
        published: r.published !== false,
    };
}

async function requireSession(req, env, admin, checkCsrf = false) {
    const authHeader = req.headers.get('Authorization') || '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const cookies = parseCookies(req);
    const rawToken = bearerToken || cookies.rahul_admin_sid;
    const session = await verifySession(rawToken, admin.session_secret);
    if (!session) return null;
    if (checkCsrf) {
        const provided = req.headers.get('X-CSRF-Token') || '';
        const expected = await hmacSign('csrf:' + session.sid, admin.session_secret);
        if (!timingSafeEqualStr(provided, expected)) return 'CSRF_INVALID';
    }
    return session;
}

const INDEXNOW_KEY = '71be5ab6449d47128256d9007ed51d7d';
async function pingIndexNow(urls) {
    try {
        const list = (Array.isArray(urls) ? urls : [urls]).filter(Boolean);
        if (!list.length) return;
        await fetch('https://api.indexnow.org/indexnow', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json; charset=utf-8' },
            body: JSON.stringify({
                host: 'rahulophile.in',
                key: INDEXNOW_KEY,
                keyLocation: `https://rahulophile.in/${INDEXNOW_KEY}.txt`,
                urlList: list,
            }),
        });
    } catch {}
}

export default {
    async fetch(req, env) {
        if (req.method === 'OPTIONS') {
            return new Response(null, { status: 204, headers: corsHeaders(req, env) });
        }

        try {
            return await handleRequest(req, env);
        } catch (err) {
            return jsonResp(req, env, 500, { error: err && err.message ? err.message : 'Internal server error' });
        }
    },
};

async function handleRequest(req, env) {
        if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_ROLE_KEY) {
            return jsonResp(req, env, 500, { error: 'Worker secrets (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY) are not configured.' });
        }

        const url = new URL(req.url);
        const pathname = url.pathname;
        const ip = req.headers.get('CF-Connecting-IP') || '0.0.0.0';

        // Public Blog Feed
        if (req.method === 'GET' && pathname === '/api/posts') {
            const res = await supa(env, 'blog_posts?published=eq.true&order=published_at.desc');
            const rows = Array.isArray(res.data) ? res.data : [];
            return jsonResp(req, env, 200, rows.map(dbRowToPost));
        }

        // Dynamic Open Graph HTML for shared post links (/blog?post=slug)
        if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/og-blog') {
            const slug = String(url.searchParams.get('post') || '').trim();
            const escAttr = (s) => String(s || '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');

            const [pageRes, postRes] = await Promise.all([
                fetch('https://www.rahulophile.in/blog.html', { redirect: 'follow' }).catch(() => null),
                slug
                    ? supa(env, `blog_posts?or=(slug.eq.${encodeURIComponent(slug)},id.eq.${encodeURIComponent(slug)})&published=eq.true&limit=1`).catch(() => null)
                    : Promise.resolve(null),
            ]);

            const row = postRes && Array.isArray(postRes.data) && postRes.data[0] ? postRes.data[0] : null;
            let html = pageRes && pageRes.ok ? await pageRes.text() : '';

            if (row) {
                const postTitle = row.title || 'Blog · Rahulophile';
                const postDesc = (row.excerpt || 'Articles, build logs, and engineering notes by Rahul Raj (Rahulophile).').slice(0, 220);
                const postUrl = `https://rahulophile.in/blog?post=${encodeURIComponent(row.slug || slug)}`;
                const rawImg = String(row.featured_image || '').trim();
                const ogImage = rawImg.startsWith('http://') || rawImg.startsWith('https://')
                    ? rawImg
                    : (rawImg ? `https://rahulophile.in/${rawImg.replace(/^\/+/, '')}` : 'https://rahulophile.in/assets/img/DP.webp');
                const imgAlt = row.featured_image_alt || postTitle;

                if (html) {
                    html = html
                        .replace(/<title>[\s\S]*?<\/title>/i, `<title>${escAttr(postTitle)} · Rahulophile</title>`)
                        .replace(/<meta\s+name="description"\s+content="[^"]*"\s*\/?>/i, `<meta name="description" content="${escAttr(postDesc)}" />`)
                        .replace(/<link\s+rel="canonical"\s+href="[^"]*"\s*\/?>/i, `<link rel="canonical" href="${escAttr(postUrl)}" />`)
                        .replace(/<meta\s+property="og:title"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:title" content="${escAttr(postTitle)}" />`)
                        .replace(/<meta\s+property="og:description"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:description" content="${escAttr(postDesc)}" />`)
                        .replace(/<meta\s+property="og:url"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:url" content="${escAttr(postUrl)}" />`)
                        .replace(
                            /<meta\s+property="og:image"\s+content="[^"]*"\s*\/?>/i,
                            `<meta property="og:image" content="${escAttr(ogImage)}" />\n    <meta property="og:image:secure_url" content="${escAttr(ogImage)}" />\n    <meta property="og:image:alt" content="${escAttr(imgAlt)}" />`
                        )
                        .replace(/<meta\s+property="og:type"\s+content="[^"]*"\s*\/?>/i, `<meta property="og:type" content="article" />`)
                        .replace(/<meta\s+name="twitter:title"\s+content="[^"]*"\s*\/?>/i, `<meta name="twitter:title" content="${escAttr(postTitle)}" />`)
                        .replace(/<meta\s+name="twitter:description"\s+content="[^"]*"\s*\/?>/i, `<meta name="twitter:description" content="${escAttr(postDesc)}" />`)
                        .replace(/<meta\s+name="twitter:image"\s+content="[^"]*"\s*\/?>/i, `<meta name="twitter:image" content="${escAttr(ogImage)}" />`);
                } else {
                    html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><title>${escAttr(postTitle)} · Rahulophile</title><meta name="description" content="${escAttr(postDesc)}" /><meta property="og:type" content="article" /><meta property="og:title" content="${escAttr(postTitle)}" /><meta property="og:description" content="${escAttr(postDesc)}" /><meta property="og:url" content="${escAttr(postUrl)}" /><meta property="og:image" content="${escAttr(ogImage)}" /><meta property="og:image:secure_url" content="${escAttr(ogImage)}" /><meta name="twitter:card" content="summary_large_image" /><meta name="twitter:title" content="${escAttr(postTitle)}" /><meta name="twitter:description" content="${escAttr(postDesc)}" /><meta name="twitter:image" content="${escAttr(ogImage)}" /></head><body><p><a href="${escAttr(postUrl)}">${escAttr(postTitle)}</a></p></body></html>`;
                }
            }

            return new Response(html || 'Not found', {
                status: html ? 200 : 404,
                headers: {
                    'Content-Type': 'text/html; charset=utf-8',
                    'Cache-Control': 'public, max-age=60',
                },
            });
        }

        if (!pathname.startsWith('/api/admin/')) {
            return jsonResp(req, env, 404, { error: 'Not found' });
        }

        const admin = await getOrInitAdmin(env);

        // GET /api/admin/session
        if (req.method === 'GET' && pathname === '/api/admin/session') {
            const session = await requireSession(req, env, admin, false);
            if (!session) return jsonResp(req, env, 200, { authenticated: false });
            const csrfToken = await hmacSign('csrf:' + session.sid, admin.session_secret);
            return jsonResp(req, env, 200, { authenticated: true, email: session.email, csrfToken });
        }

        // POST /api/admin/login (Rate-limited: 5 attempts / 15 min + 15-min lockout)
        if (req.method === 'POST' && pathname === '/api/admin/login') {
            const ipKey = `login:ip:${ip}`;
            const ipCheck = await checkRateLimit(env, ipKey, 5, 15 * 60 * 1000);
            if (!ipCheck.allowed) {
                return jsonResp(req, env, 429, { error: `Too many login attempts. Try again in ${ipCheck.retryAfterSeconds}s.`, retryAfterSeconds: ipCheck.retryAfterSeconds }, { 'Retry-After': String(ipCheck.retryAfterSeconds) });
            }

            const body = await req.json().catch(() => ({}));
            const email = String(body.email || '').trim().toLowerCase();
            const password = String(body.password || '');
            const emailKey = `login:email:${email || 'empty'}`;
            const emailCheck = await checkRateLimit(env, emailKey, 5, 15 * 60 * 1000);
            if (!emailCheck.allowed) {
                return jsonResp(req, env, 429, { error: `Too many attempts for this account. Try again in ${emailCheck.retryAfterSeconds}s.`, retryAfterSeconds: emailCheck.retryAfterSeconds }, { 'Retry-After': String(emailCheck.retryAfterSeconds) });
            }

            if (admin.lock_until && Date.now() < Number(admin.lock_until)) {
                const retry = Math.max(1, Math.ceil((Number(admin.lock_until) - Date.now()) / 1000));
                return jsonResp(req, env, 429, { error: `Account temporarily locked. Try again in ${retry}s.`, retryAfterSeconds: retry }, { 'Retry-After': String(retry) });
            }

            const ok = email === admin.email && (await verifyPassword(password, admin.password_salt, admin.password_hash));
            if (!ok) {
                await recordRateLimit(env, ipKey, 15 * 60 * 1000);
                await recordRateLimit(env, emailKey, 15 * 60 * 1000);
                if (email === admin.email) {
                    const nextFails = (admin.failed_attempts || 0) + 1;
                    await supa(env, `admin_users?id=eq.${admin.id}`, {
                        method: 'PATCH',
                        body: nextFails >= 5
                            ? { failed_attempts: 0, lock_until: Date.now() + 15 * 60 * 1000 }
                            : { failed_attempts: nextFails },
                    });
                }
                return jsonResp(req, env, 401, { error: 'Invalid email or password.' });
            }

            await clearRateLimit(env, ipKey);
            await clearRateLimit(env, emailKey);
            await supa(env, `admin_users?id=eq.${admin.id}`, {
                method: 'PATCH',
                body: { failed_attempts: 0, lock_until: 0 },
            });

            const sid = randomHex(24);
            const exp = Date.now() + 2 * 60 * 60 * 1000;
            const token = await signSession({ sid, email: admin.email, exp }, admin.session_secret);
            const csrfToken = await hmacSign('csrf:' + sid, admin.session_secret);

            return jsonResp(
                req,
                env,
                200,
                { authenticated: true, email: admin.email, csrfToken, sessionToken: token },
                { 'Set-Cookie': `rahul_admin_sid=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=7200` }
            );
        }

        // POST /api/admin/logout
        if (req.method === 'POST' && pathname === '/api/admin/logout') {
            const session = await requireSession(req, env, admin, true);
            if (!session) return jsonResp(req, env, 401, { error: 'Unauthorized' });
            if (session === 'CSRF_INVALID') return jsonResp(req, env, 403, { error: 'Invalid CSRF token' });
            return jsonResp(
                req,
                env,
                200,
                { ok: true },
                { 'Set-Cookie': 'rahul_admin_sid=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0' }
            );
        }

        // POST /api/admin/forgot-password (Rate-limited: 3 / 30 min)
        if (req.method === 'POST' && pathname === '/api/admin/forgot-password') {
            const ipKey = `forgot:ip:${ip}`;
            const ipCheck = await checkRateLimit(env, ipKey, 3, 30 * 60 * 1000);
            if (!ipCheck.allowed) {
                return jsonResp(req, env, 429, { error: `Forgot-password limit exceeded. Try again in ${ipCheck.retryAfterSeconds}s.`, retryAfterSeconds: ipCheck.retryAfterSeconds }, { 'Retry-After': String(ipCheck.retryAfterSeconds) });
            }

            const body = await req.json().catch(() => ({}));
            const email = String(body.email || '').trim().toLowerCase();
            const emailKey = `forgot:email:${email || 'empty'}`;
            const emailCheck = await checkRateLimit(env, emailKey, 3, 30 * 60 * 1000);
            if (!emailCheck.allowed) {
                return jsonResp(req, env, 429, { error: `Too many reset requests. Try again in ${emailCheck.retryAfterSeconds}s.`, retryAfterSeconds: emailCheck.retryAfterSeconds }, { 'Retry-After': String(emailCheck.retryAfterSeconds) });
            }

            await recordRateLimit(env, ipKey, 30 * 60 * 1000);
            await recordRateLimit(env, emailKey, 30 * 60 * 1000);

            if (email === admin.email) {
                const arr = new Uint32Array(1);
                crypto.getRandomValues(arr);
                const otp = String(100000 + (arr[0] % 900000));
                const salt = randomHex(16);
                const otpHash = await sha256(salt + ':' + otp);

                await supa(env, `password_resets?email=eq.${encodeURIComponent(email)}&used=eq.false`, {
                    method: 'PATCH',
                    body: { used: true },
                });
                await supa(env, 'password_resets', {
                    method: 'POST',
                    body: {
                        email,
                        salt,
                        otp_hash: otpHash,
                        expires_at: Date.now() + 10 * 60 * 1000,
                        attempts: 0,
                        used: false,
                    },
                });
                await sendResetEmail(env, admin.email, otp);
            }

            return jsonResp(req, env, 200, {
                ok: true,
                message: 'If that admin account exists, a 6-digit reset code has been sent to your email.',
            });
        }

        // POST /api/admin/verify-reset-otp (Rate-limited: 5 / 15 min, max 3 OTP tries)
        if (req.method === 'POST' && pathname === '/api/admin/verify-reset-otp') {
            const ipKey = `verify-otp:ip:${ip}`;
            const ipCheck = await checkRateLimit(env, ipKey, 5, 15 * 60 * 1000);
            if (!ipCheck.allowed) {
                return jsonResp(req, env, 429, { error: `Too many verification attempts. Try again in ${ipCheck.retryAfterSeconds}s.`, retryAfterSeconds: ipCheck.retryAfterSeconds }, { 'Retry-After': String(ipCheck.retryAfterSeconds) });
            }

            const body = await req.json().catch(() => ({}));
            const email = String(body.email || '').trim().toLowerCase();
            const otp = String(body.otp || '').trim();

            await recordRateLimit(env, ipKey, 15 * 60 * 1000);

            const resetRes = await supa(env, `password_resets?email=eq.${encodeURIComponent(email)}&used=eq.false&order=created_at.desc&limit=1`);
            const resetRow = Array.isArray(resetRes.data) && resetRes.data[0];

            if (!resetRow || email !== admin.email || Date.now() > Number(resetRow.expires_at)) {
                return jsonResp(req, env, 400, { error: 'Invalid or expired reset code.' });
            }

            const candidateHash = await sha256(resetRow.salt + ':' + otp);
            if (!timingSafeEqualStr(candidateHash, resetRow.otp_hash)) {
                const tries = (resetRow.attempts || 0) + 1;
                await supa(env, `password_resets?id=eq.${resetRow.id}`, {
                    method: 'PATCH',
                    body: tries >= 3 ? { attempts: tries, used: true } : { attempts: tries },
                });
                return jsonResp(req, env, 400, { error: 'Invalid or expired reset code.' });
            }

            return jsonResp(req, env, 200, { ok: true, message: 'Code verified.' });
        }

        // POST /api/admin/reset-password (Rate-limited: 5 / 15 min, max 3 OTP tries)
        if (req.method === 'POST' && pathname === '/api/admin/reset-password') {
            const ipKey = `reset:ip:${ip}`;
            const ipCheck = await checkRateLimit(env, ipKey, 5, 15 * 60 * 1000);
            if (!ipCheck.allowed) {
                return jsonResp(req, env, 429, { error: `Too many reset attempts. Try again in ${ipCheck.retryAfterSeconds}s.`, retryAfterSeconds: ipCheck.retryAfterSeconds }, { 'Retry-After': String(ipCheck.retryAfterSeconds) });
            }

            const body = await req.json().catch(() => ({}));
            const email = String(body.email || '').trim().toLowerCase();
            const otp = String(body.otp || '').trim();
            const newPassword = String(body.newPassword || '');

            await recordRateLimit(env, ipKey, 15 * 60 * 1000);

            const strengthErr = validatePasswordStrength(newPassword);
            if (strengthErr) return jsonResp(req, env, 400, { error: strengthErr });

            const resetRes = await supa(env, `password_resets?email=eq.${encodeURIComponent(email)}&used=eq.false&order=created_at.desc&limit=1`);
            const resetRow = Array.isArray(resetRes.data) && resetRes.data[0];

            if (!resetRow || email !== admin.email || Date.now() > Number(resetRow.expires_at)) {
                return jsonResp(req, env, 400, { error: 'Invalid or expired reset code.' });
            }

            const candidateHash = await sha256(resetRow.salt + ':' + otp);
            if (!timingSafeEqualStr(candidateHash, resetRow.otp_hash)) {
                const tries = (resetRow.attempts || 0) + 1;
                await supa(env, `password_resets?id=eq.${resetRow.id}`, {
                    method: 'PATCH',
                    body: tries >= 3 ? { attempts: tries, used: true } : { attempts: tries },
                });
                return jsonResp(req, env, 400, { error: 'Invalid or expired reset code.' });
            }

            const { salt, hash } = await hashPassword(newPassword);
            await supa(env, `password_resets?id=eq.${resetRow.id}`, { method: 'PATCH', body: { used: true } });
            await supa(env, `admin_users?id=eq.${admin.id}`, {
                method: 'PATCH',
                body: {
                    password_salt: salt,
                    password_hash: hash,
                    session_secret: randomHex(32),
                    failed_attempts: 0,
                    lock_until: 0,
                    updated_at: new Date().toISOString(),
                },
            });
            await clearRateLimit(env, ipKey);

            return jsonResp(req, env, 200, { ok: true, message: 'Password reset successful. Please sign in.' });
        }

        // GET /api/admin/posts
        if (req.method === 'GET' && pathname === '/api/admin/posts') {
            const session = await requireSession(req, env, admin, false);
            if (!session) return jsonResp(req, env, 401, { error: 'Unauthorized' });
            const res = await supa(env, 'blog_posts?order=published_at.desc');
            const rows = Array.isArray(res.data) ? res.data : [];
            return jsonResp(req, env, 200, { posts: rows.map(dbRowToPost) });
        }

        // POST /api/admin/posts
        if (req.method === 'POST' && pathname === '/api/admin/posts') {
            const session = await requireSession(req, env, admin, true);
            if (!session) return jsonResp(req, env, 401, { error: 'Unauthorized' });
            if (session === 'CSRF_INVALID') return jsonResp(req, env, 403, { error: 'Invalid CSRF token' });

            const body = await req.json().catch(() => ({}));
            const title = String(body.title || '').trim();
            const excerpt = String(body.excerpt || '').trim();
            if (!title || !excerpt) return jsonResp(req, env, 400, { error: 'Title and excerpt are required.' });

            const contentHtml = sanitizeRichHtml(body.contentHtml || '');
            const content = String(body.content || contentHtml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')).trim();
            const slug = slugify(body.slug || title);
            const id = slug + '-' + randomHex(3);
            const nowIso = new Date().toISOString();

            const row = {
                id,
                slug,
                title,
                excerpt,
                content,
                content_html: contentHtml,
                key_points: Array.isArray(body.keyPoints) ? body.keyPoints.map((k) => String(k || '').trim()).filter(Boolean).slice(0, 12) : [],
                sources: Array.isArray(body.sources) ? body.sources.filter((s) => s && s.label && sanitizeSafeUrl(s.url, false)).slice(0, 30) : [],
                faqs: Array.isArray(body.faqs) ? body.faqs.filter((f) => f && f.question && f.answer).slice(0, 20) : [],
                reading_time: Number(body.readingTime) > 0 ? Math.round(Number(body.readingTime)) : Math.max(1, Math.ceil(content.split(/\s+/).filter(Boolean).length / 200)),
                category: ALLOWED_CATEGORIES.has(body.category) ? body.category : 'General',
                featured_image: sanitizeSafeUrl(body.featuredImage, true),
                featured_image_alt: String(body.featuredImageAlt || title).trim(),
                author: String(body.author || 'Rahul Raj').trim() || 'Rahul Raj',
                published_at: body.publishedAt || nowIso,
                updated_at: nowIso,
                url: sanitizeSafeUrl(body.url, false),
                published: body.published !== false,
            };

            const res = await supa(env, 'blog_posts', { method: 'POST', body: row });
            if (!res.ok) return jsonResp(req, env, 500, { error: 'Failed to save post to Supabase.' });
            const saved = Array.isArray(res.data) ? res.data[0] : row;
            if (saved && saved.published !== false) {
                await pingIndexNow([
                    'https://rahulophile.in/blog',
                    `https://rahulophile.in/blog?post=${encodeURIComponent(saved.slug || saved.id)}`,
                ]);
            }
            return jsonResp(req, env, 201, { post: dbRowToPost(saved) });
        }

        // PUT /api/admin/posts/:id
        if (req.method === 'PUT' && pathname.startsWith('/api/admin/posts/')) {
            const session = await requireSession(req, env, admin, true);
            if (!session) return jsonResp(req, env, 401, { error: 'Unauthorized' });
            if (session === 'CSRF_INVALID') return jsonResp(req, env, 403, { error: 'Invalid CSRF token' });

            const targetId = decodeURIComponent(pathname.slice('/api/admin/posts/'.length));
            const body = await req.json().catch(() => ({}));
            const patch = { updated_at: new Date().toISOString() };
            if (body.title !== undefined) patch.title = String(body.title).trim();
            if (body.slug !== undefined) patch.slug = slugify(body.slug || body.title);
            if (body.excerpt !== undefined) patch.excerpt = String(body.excerpt).trim();
            if (body.contentHtml !== undefined) patch.content_html = sanitizeRichHtml(body.contentHtml);
            if (body.content !== undefined) patch.content = String(body.content).trim();
            if (body.keyPoints !== undefined) {
                patch.key_points = Array.isArray(body.keyPoints)
                    ? body.keyPoints.map((k) => String(k || '').trim()).filter(Boolean).slice(0, 12)
                    : [];
            }
            if (body.sources !== undefined) {
                patch.sources = Array.isArray(body.sources)
                    ? body.sources
                        .map((s) => ({
                            label: String(s && s.label ? s.label : '').trim(),
                            url: sanitizeSafeUrl(s && s.url ? s.url : '', false),
                            note: String(s && s.note ? s.note : '').trim(),
                        }))
                        .filter((s) => s.label && s.url)
                        .slice(0, 30)
                    : [];
            }
            if (body.faqs !== undefined) {
                patch.faqs = Array.isArray(body.faqs)
                    ? body.faqs
                        .map((f) => ({
                            question: String(f && f.question ? f.question : '').trim(),
                            answer: String(f && f.answer ? f.answer : '').trim(),
                        }))
                        .filter((f) => f.question && f.answer)
                        .slice(0, 20)
                    : [];
            }
            if (body.readingTime !== undefined) patch.reading_time = Number(body.readingTime) || 1;
            if (body.category && ALLOWED_CATEGORIES.has(body.category)) patch.category = body.category;
            if (body.featuredImage !== undefined) patch.featured_image = sanitizeSafeUrl(body.featuredImage, true);
            if (body.featuredImageAlt !== undefined) patch.featured_image_alt = String(body.featuredImageAlt).trim();
            if (body.author !== undefined) patch.author = String(body.author).trim() || 'Rahul Raj';
            if (body.url !== undefined) patch.url = sanitizeSafeUrl(body.url, false);
            if (body.published !== undefined) patch.published = Boolean(body.published);

            const res = await supa(env, `blog_posts?id=eq.${encodeURIComponent(targetId)}`, { method: 'PATCH', body: patch });
            if (!res.ok || !Array.isArray(res.data) || !res.data[0]) {
                return jsonResp(req, env, 404, { error: 'Post not found.' });
            }
            const updated = res.data[0];
            if (updated.published !== false) {
                await pingIndexNow([
                    'https://rahulophile.in/blog',
                    `https://rahulophile.in/blog?post=${encodeURIComponent(updated.slug || updated.id)}`,
                ]);
            }
            return jsonResp(req, env, 200, { post: dbRowToPost(updated) });
        }

        // DELETE /api/admin/posts/:id
        if (req.method === 'DELETE' && pathname.startsWith('/api/admin/posts/')) {
            const session = await requireSession(req, env, admin, true);
            if (!session) return jsonResp(req, env, 401, { error: 'Unauthorized' });
            if (session === 'CSRF_INVALID') return jsonResp(req, env, 403, { error: 'Invalid CSRF token' });

            const targetId = decodeURIComponent(pathname.slice('/api/admin/posts/'.length));
            await supa(env, `blog_posts?id=eq.${encodeURIComponent(targetId)}`, { method: 'DELETE' });
            return jsonResp(req, env, 200, { ok: true });
        }

        // POST /api/admin/upload-image (Supabase Storage)
        if (req.method === 'POST' && pathname === '/api/admin/upload-image') {
            const session = await requireSession(req, env, admin, true);
            if (!session) return jsonResp(req, env, 401, { error: 'Unauthorized' });
            if (session === 'CSRF_INVALID') return jsonResp(req, env, 403, { error: 'Invalid CSRF token' });

            const body = await req.json().catch(() => ({}));
            const dataUrl = String(body.dataUrl || '');
            const match = dataUrl.match(/^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=\s]+)$/i);
            if (!match) {
                return jsonResp(req, env, 400, { error: 'Invalid image format. Use PNG, JPG, WEBP, or GIF.' });
            }

            const mimeType = match[1].toLowerCase() === 'image/jpg' ? 'image/jpeg' : match[1].toLowerCase();
            const extMap = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif' };
            const ext = extMap[mimeType] || 'png';
            const rawBase64 = match[2].replace(/\s+/g, '');

            let bytes;
            try {
                const bin = atob(rawBase64);
                bytes = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            } catch {
                return jsonResp(req, env, 400, { error: 'Corrupted image data.' });
            }

            if (bytes.byteLength > 5 * 1024 * 1024) {
                return jsonResp(req, env, 400, { error: 'Image must be 5MB or smaller.' });
            }

            const baseUrl = env.SUPABASE_URL.replace(/\/rest\/v1\/?$/i, '').replace(/\/+$/, '');
            const bucket = 'blog-images';
            const bucketCheck = await fetch(`${baseUrl}/storage/v1/bucket/${bucket}`, {
                headers: {
                    apikey: env.SUPABASE_SERVICE_ROLE_KEY,
                    Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
                },
            });
            if (!bucketCheck.ok) {
                const createBucket = await fetch(`${baseUrl}/storage/v1/bucket`, {
                    method: 'POST',
                    headers: {
                        apikey: env.SUPABASE_SERVICE_ROLE_KEY,
                        Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ id: bucket, name: bucket, public: true }),
                });
                if (!createBucket.ok) {
                    const errTxt = await createBucket.text();
                    return jsonResp(req, env, 500, { error: 'Storage bucket setup failed: ' + errTxt });
                }
            }

            const safeBase = slugify(String(body.filename || 'image').replace(/\.[^.]+$/, '')).slice(0, 40);
            const objectName = `${Date.now()}-${randomHex(6)}-${safeBase}.${ext}`;
            const uploadRes = await fetch(`${baseUrl}/storage/v1/object/${bucket}/${objectName}`, {
                method: 'POST',
                headers: {
                    apikey: env.SUPABASE_SERVICE_ROLE_KEY,
                    Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
                    'Content-Type': mimeType,
                    'x-upsert': 'false',
                },
                body: bytes,
            });
            if (!uploadRes.ok) {
                const errTxt = await uploadRes.text();
                return jsonResp(req, env, 500, { error: 'Image upload failed: ' + errTxt });
            }

            const publicUrl = `${baseUrl}/storage/v1/object/public/${bucket}/${objectName}`;
            return jsonResp(req, env, 200, { ok: true, path: publicUrl });
        }

        return jsonResp(req, env, 404, { error: 'Endpoint not found.' });
}
