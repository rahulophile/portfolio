'use strict';

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const BLOGS_PATH = path.join(ROOT_DIR, 'data', 'blogs.json');
const AUTH_PATH = path.join(__dirname, '.admin-auth.json');
const PORT = Number(process.env.PORT || 8000);

const ALLOWED_CATEGORIES = new Set([
    'Build logs',
    'General',
    'Lessons',
    'News',
    'Tools',
    'Tutorials',
]);

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.webp': 'image/webp',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.otf': 'font/otf',
    '.woff2': 'font/woff2',
    '.xml': 'application/xml; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
    '.webmanifest': 'application/manifest+json; charset=utf-8',
};

/**
 * Sliding-window in-memory rate limiter.
 */
class RateLimiter {
    constructor({ maxAttempts, windowMs }) {
        this.maxAttempts = maxAttempts;
        this.windowMs = windowMs;
        this.hits = new Map();
    }

    _prune(key, now) {
        const list = (this.hits.get(key) || []).filter((ts) => now - ts < this.windowMs);
        if (list.length === 0) {
            this.hits.delete(key);
        } else {
            this.hits.set(key, list);
        }
        return list;
    }

    check(key) {
        const now = Date.now();
        const list = this._prune(key, now);
        if (list.length >= this.maxAttempts) {
            const oldest = list[0];
            const retryAfterSeconds = Math.max(1, Math.ceil((this.windowMs - (now - oldest)) / 1000));
            return { allowed: false, retryAfterSeconds, remaining: 0 };
        }
        return { allowed: true, retryAfterSeconds: 0, remaining: this.maxAttempts - list.length };
    }

    record(key) {
        const now = Date.now();
        const list = this._prune(key, now);
        list.push(now);
        this.hits.set(key, list);
    }

    reset(key) {
        this.hits.delete(key);
    }
}

// Strict rate limiters for Login and Forgot/Reset Password
const loginIpLimiter = new RateLimiter({ maxAttempts: 5, windowMs: 15 * 60 * 1000 });
const loginEmailLimiter = new RateLimiter({ maxAttempts: 5, windowMs: 15 * 60 * 1000 });
const forgotIpLimiter = new RateLimiter({ maxAttempts: 3, windowMs: 30 * 60 * 1000 });
const forgotEmailLimiter = new RateLimiter({ maxAttempts: 3, windowMs: 30 * 60 * 1000 });
const resetIpLimiter = new RateLimiter({ maxAttempts: 5, windowMs: 15 * 60 * 1000 });

// Active CSRF tokens keyed by session ID
const csrfStore = new Map();

function hashPassword(password, saltHex) {
    const salt = saltHex || crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
    return { salt, hash: derived };
}

function verifyPassword(password, salt, expectedHash) {
    const { hash } = hashPassword(password, salt);
    const a = Buffer.from(hash, 'hex');
    const b = Buffer.from(expectedHash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sha256(value) {
    return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function loadOrInitAuth() {
    if (fs.existsSync(AUTH_PATH)) {
        return JSON.parse(fs.readFileSync(AUTH_PATH, 'utf8'));
    }

    const email = (process.env.ADMIN_EMAIL || 'rahultime2018@gmail.com').trim().toLowerCase();
    const initialPassword = process.env.ADMIN_PASSWORD || crypto.randomBytes(12).toString('base64url') + '!A9';
    const { salt, hash } = hashPassword(initialPassword);
    const auth = {
        email,
        passwordSalt: salt,
        passwordHash: hash,
        sessionSecret: process.env.ADMIN_SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
        failedAttempts: 0,
        lockUntil: 0,
        resetToken: null,
    };

    fs.writeFileSync(AUTH_PATH, JSON.stringify(auth, null, 2), { mode: 0o600 });

    console.log('\n============================================================');
    console.log('  ADMIN ACCOUNT INITIALIZED (saved to server/.admin-auth.json)');
    console.log(`  Email   : ${email}`);
    if (!process.env.ADMIN_PASSWORD) {
        console.log(`  Password: ${initialPassword}`);
        console.log('  (Save this password or use Forgot Password to reset it.)');
    }
    console.log('============================================================\n');

    return auth;
}

function saveAuth(auth) {
    const tmp = AUTH_PATH + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(auth, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, AUTH_PATH);
}

function readBlogs() {
    try {
        const raw = fs.readFileSync(BLOGS_PATH, 'utf8');
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function writeBlogs(posts) {
    const dir = path.dirname(BLOGS_PATH);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = BLOGS_PATH + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(posts, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, BLOGS_PATH);
}

function getClientIp(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) {
        return fwd.split(',')[0].trim();
    }
    return req.socket.remoteAddress || '127.0.0.1';
}

function parseCookies(req) {
    const header = req.headers.cookie || '';
    const out = {};
    for (const part of header.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        out[k] = decodeURIComponent(v);
    }
    return out;
}

function signSession(payloadObj, secret) {
    const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
    const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
    return `${payload}.${sig}`;
}

function verifySession(token, secret) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    const [payload, sig] = token.split('.');
    const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

    try {
        const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
        if (!data.exp || Date.now() > data.exp) return null;
        return data;
    } catch {
        return null;
    }
}

function setSecurityHeaders(res, isApiOrAdmin) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (isApiOrAdmin) {
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    }
}

function sendJson(res, status, data, extraHeaders = {}) {
    setSecurityHeaders(res, true);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        ...extraHeaders,
    });
    res.end(JSON.stringify(data));
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
    return new Promise((resolve, reject) => {
        let total = 0;
        const chunks = [];
        req.on('data', (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
                reject(new Error('PAYLOAD_TOO_LARGE'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                const raw = Buffer.concat(chunks).toString('utf8');
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(new Error('INVALID_JSON'));
            }
        });
        req.on('error', reject);
    });
}

function sanitizeSafeUrl(raw, allowRelative = false) {
    const val = String(raw || '').trim();
    if (!val) return '';
    if (allowRelative && !val.includes(':') && !val.startsWith('//')) {
        return val;
    }
    try {
        const parsed = new URL(val);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            return val;
        }
    } catch {
        return '';
    }
    return '';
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

async function dispatchResetCode(email, otp) {
    const webhook = process.env.ADMIN_WEBHOOK_URL;
    if (webhook) {
        try {
            await fetch(webhook, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    event: 'admin_password_reset',
                    email,
                    otp,
                    expiresInMinutes: 10,
                }),
            });
            return;
        } catch (err) {
            console.error('Webhook dispatch failed:', err.message);
        }
    }
    console.log('\n------------------------------------------------------------');
    console.log(`  [PASSWORD RESET OTP] for ${email}: ${otp} (expires in 10 min)`);
    console.log('------------------------------------------------------------\n');
}

function getOrCreateCsrf(sid) {
    let token = csrfStore.get(sid);
    if (!token) {
        token = crypto.randomBytes(32).toString('hex');
        csrfStore.set(sid, token);
    }
    return token;
}

function requireAuth(req, res, auth, checkCsrf = false) {
    const cookies = parseCookies(req);
    const session = verifySession(cookies.rahul_admin_sid, auth.sessionSecret);
    if (!session) {
        sendJson(res, 401, { error: 'Unauthorized. Please sign in.' });
        return null;
    }
    if (checkCsrf) {
        const expectedCsrf = csrfStore.get(session.sid);
        const provided = req.headers['x-csrf-token'];
        if (!expectedCsrf || !provided || typeof provided !== 'string') {
            sendJson(res, 403, { error: 'Invalid CSRF token.' });
            return null;
        }
        const a = Buffer.from(expectedCsrf);
        const b = Buffer.from(provided);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
            sendJson(res, 403, { error: 'Invalid CSRF token.' });
            return null;
        }
    }
    return session;
}

function serveStatic(req, res, pathname) {
    let relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    if (relPath === 'work') relPath = 'work.html';
    if (relPath === 'blog') relPath = 'blog.html';
    if (relPath === 'admin') relPath = 'admin.html';

    // Block access to server/ and hidden dotfiles
    if (relPath.startsWith('server/') || relPath.startsWith('.')) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
    }

    const absPath = path.resolve(ROOT_DIR, relPath);
    if (!absPath.startsWith(ROOT_DIR + path.sep) && absPath !== path.join(ROOT_DIR, 'index.html')) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
    }

    if (!fs.existsSync(absPath) || fs.statSync(absPath).isDirectory()) {
        res.writeHead(404);
        res.end('Not Found');
        return;
    }

    const ext = path.extname(absPath).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    setSecurityHeaders(res, relPath === 'admin.html');
    res.writeHead(200, { 'Content-Type': mime });
    fs.createReadStream(absPath).pipe(res);
}

const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = decodeURIComponent(parsedUrl.pathname);
    const ip = getClientIp(req);

    if (!pathname.startsWith('/api/admin/')) {
        serveStatic(req, res, pathname);
        return;
    }

    const auth = loadOrInitAuth();

    // GET /api/admin/session
    if (req.method === 'GET' && pathname === '/api/admin/session') {
        const cookies = parseCookies(req);
        const session = verifySession(cookies.rahul_admin_sid, auth.sessionSecret);
        if (!session) {
            return sendJson(res, 200, { authenticated: false });
        }
        const csrfToken = getOrCreateCsrf(session.sid);
        return sendJson(res, 200, {
            authenticated: true,
            email: session.email,
            csrfToken,
        });
    }

    // POST /api/admin/login
    if (req.method === 'POST' && pathname === '/api/admin/login') {
        const ipCheck = loginIpLimiter.check(ip);
        if (!ipCheck.allowed) {
            return sendJson(
                res,
                429,
                {
                    error: `Too many login attempts. Try again in ${ipCheck.retryAfterSeconds}s.`,
                    retryAfterSeconds: ipCheck.retryAfterSeconds,
                },
                { 'Retry-After': String(ipCheck.retryAfterSeconds) }
            );
        }

        let body;
        try {
            body = await readJsonBody(req);
        } catch {
            return sendJson(res, 400, { error: 'Invalid request body.' });
        }

        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');

        const emailCheck = loginEmailLimiter.check(email || 'empty');
        if (!emailCheck.allowed) {
            return sendJson(
                res,
                429,
                {
                    error: `Too many login attempts for this account. Try again in ${emailCheck.retryAfterSeconds}s.`,
                    retryAfterSeconds: emailCheck.retryAfterSeconds,
                },
                { 'Retry-After': String(emailCheck.retryAfterSeconds) }
            );
        }

        if (auth.lockUntil && Date.now() < auth.lockUntil) {
            const retryAfterSeconds = Math.max(1, Math.ceil((auth.lockUntil - Date.now()) / 1000));
            return sendJson(
                res,
                429,
                {
                    error: `Account temporarily locked due to failed attempts. Try again in ${retryAfterSeconds}s.`,
                    retryAfterSeconds,
                },
                { 'Retry-After': String(retryAfterSeconds) }
            );
        }

        const emailMatch = email === auth.email;
        const passMatch = emailMatch && verifyPassword(password, auth.passwordSalt, auth.passwordHash);

        if (!emailMatch || !passMatch) {
            loginIpLimiter.record(ip);
            loginEmailLimiter.record(email || 'empty');
            if (emailMatch) {
                auth.failedAttempts = (auth.failedAttempts || 0) + 1;
                if (auth.failedAttempts >= 5) {
                    auth.lockUntil = Date.now() + 15 * 60 * 1000;
                    auth.failedAttempts = 0;
                }
                saveAuth(auth);
            }
            return sendJson(res, 401, { error: 'Invalid email or password.' });
        }

        // Successful login
        loginIpLimiter.reset(ip);
        loginEmailLimiter.reset(email);
        auth.failedAttempts = 0;
        auth.lockUntil = 0;
        saveAuth(auth);

        const sid = crypto.randomBytes(24).toString('hex');
        const exp = Date.now() + 2 * 60 * 60 * 1000; // 2 hours
        const token = signSession({ sid, email: auth.email, exp }, auth.sessionSecret);
        const csrfToken = getOrCreateCsrf(sid);
        const isHttps = req.headers['x-forwarded-proto'] === 'https';

        const cookieParts = [
            `rahul_admin_sid=${encodeURIComponent(token)}`,
            'HttpOnly',
            'SameSite=Strict',
            'Path=/',
            'Max-Age=7200',
        ];
        if (isHttps) cookieParts.push('Secure');

        return sendJson(
            res,
            200,
            { authenticated: true, email: auth.email, csrfToken },
            { 'Set-Cookie': cookieParts.join('; ') }
        );
    }

    // POST /api/admin/logout
    if (req.method === 'POST' && pathname === '/api/admin/logout') {
        const session = requireAuth(req, res, auth, true);
        if (!session) return;
        csrfStore.delete(session.sid);
        return sendJson(
            res,
            200,
            { ok: true },
            { 'Set-Cookie': 'rahul_admin_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' }
        );
    }

    // POST /api/admin/forgot-password
    if (req.method === 'POST' && pathname === '/api/admin/forgot-password') {
        const ipCheck = forgotIpLimiter.check(ip);
        if (!ipCheck.allowed) {
            return sendJson(
                res,
                429,
                {
                    error: `Forgot-password rate limit exceeded. Try again in ${ipCheck.retryAfterSeconds}s.`,
                    retryAfterSeconds: ipCheck.retryAfterSeconds,
                },
                { 'Retry-After': String(ipCheck.retryAfterSeconds) }
            );
        }

        let body;
        try {
            body = await readJsonBody(req);
        } catch {
            return sendJson(res, 400, { error: 'Invalid request body.' });
        }

        const email = String(body.email || '').trim().toLowerCase();
        const emailCheck = forgotEmailLimiter.check(email || 'empty');
        if (!emailCheck.allowed) {
            return sendJson(
                res,
                429,
                {
                    error: `Too many reset requests for this email. Try again in ${emailCheck.retryAfterSeconds}s.`,
                    retryAfterSeconds: emailCheck.retryAfterSeconds,
                },
                { 'Retry-After': String(emailCheck.retryAfterSeconds) }
            );
        }

        forgotIpLimiter.record(ip);
        forgotEmailLimiter.record(email || 'empty');

        if (email === auth.email) {
            const otp = String(crypto.randomInt(100000, 1000000));
            const salt = crypto.randomBytes(16).toString('hex');
            auth.resetToken = {
                hash: sha256(salt + ':' + otp),
                salt,
                expiresAt: Date.now() + 10 * 60 * 1000, // 10 minutes
                attempts: 0,
            };
            saveAuth(auth);
            await dispatchResetCode(auth.email, otp);
        }

        return sendJson(res, 200, {
            ok: true,
            message: 'If that admin account exists, a 6-digit reset code has been dispatched (check server console / webhook).',
        });
    }

    // POST /api/admin/reset-password
    if (req.method === 'POST' && pathname === '/api/admin/reset-password') {
        const ipCheck = resetIpLimiter.check(ip);
        if (!ipCheck.allowed) {
            return sendJson(
                res,
                429,
                {
                    error: `Too many reset verification attempts. Try again in ${ipCheck.retryAfterSeconds}s.`,
                    retryAfterSeconds: ipCheck.retryAfterSeconds,
                },
                { 'Retry-After': String(ipCheck.retryAfterSeconds) }
            );
        }

        let body;
        try {
            body = await readJsonBody(req);
        } catch {
            return sendJson(res, 400, { error: 'Invalid request body.' });
        }

        const email = String(body.email || '').trim().toLowerCase();
        const otp = String(body.otp || '').trim();
        const newPassword = String(body.newPassword || '');

        resetIpLimiter.record(ip);

        const strengthErr = validatePasswordStrength(newPassword);
        if (strengthErr) {
            return sendJson(res, 400, { error: strengthErr });
        }

        if (email !== auth.email || !auth.resetToken || Date.now() > auth.resetToken.expiresAt) {
            return sendJson(res, 400, { error: 'Invalid or expired reset code.' });
        }

        const candidateHash = sha256(auth.resetToken.salt + ':' + otp);
        const a = Buffer.from(candidateHash, 'hex');
        const b = Buffer.from(auth.resetToken.hash, 'hex');

        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
            auth.resetToken.attempts = (auth.resetToken.attempts || 0) + 1;
            if (auth.resetToken.attempts >= 3) {
                auth.resetToken = null;
            }
            saveAuth(auth);
            return sendJson(res, 400, { error: 'Invalid or expired reset code.' });
        }

        const { salt, hash } = hashPassword(newPassword);
        auth.passwordSalt = salt;
        auth.passwordHash = hash;
        auth.resetToken = null;
        auth.failedAttempts = 0;
        auth.lockUntil = 0;
        // Rotate session secret so all previous sessions are immediately invalidated
        auth.sessionSecret = crypto.randomBytes(32).toString('hex');
        saveAuth(auth);
        csrfStore.clear();
        resetIpLimiter.reset(ip);

        return sendJson(res, 200, { ok: true, message: 'Password reset successful. Please sign in.' });
    }

    // GET /api/admin/posts
    if (req.method === 'GET' && pathname === '/api/admin/posts') {
        const session = requireAuth(req, res, auth, false);
        if (!session) return;
        return sendJson(res, 200, { posts: readBlogs() });
    }

    // POST /api/admin/posts
    if (req.method === 'POST' && pathname === '/api/admin/posts') {
        const session = requireAuth(req, res, auth, true);
        if (!session) return;

        let body;
        try {
            body = await readJsonBody(req);
        } catch {
            return sendJson(res, 400, { error: 'Invalid request body.' });
        }

        const title = String(body.title || '').trim();
        const excerpt = String(body.excerpt || '').trim();
        const rawHtml = String(body.contentHtml || '').trim();
        const sanitizeRichHtml = (html) => {
            return String(html || '')
                .replace(/<script[\s\S]*?>[\s\S]*?<\/script>/gi, '')
                .replace(/<style[\s\S]*?>[\s\S]*?<\/style>/gi, '')
                .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
                .replace(/javascript:/gi, '')
                .replace(/<iframe(?![^>]*src=["']https:\/\/www\.youtube\.com\/embed\/)[^>]*>[\s\S]*?<\/iframe>/gi, '');
        };
        const contentHtml = rawHtml ? sanitizeRichHtml(rawHtml) : '';
        const content = String(body.content || contentHtml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')).trim();
        if (!title || !excerpt) {
            return sendJson(res, 400, { error: 'Title and excerpt are required.' });
        }

        const category = ALLOWED_CATEGORIES.has(body.category) ? body.category : 'General';
        const slug = slugify(body.slug || title);
        const id = slug + '-' + crypto.randomBytes(3).toString('hex');
        const keyPoints = Array.isArray(body.keyPoints)
            ? body.keyPoints.map((k) => String(k || '').trim()).filter(Boolean).slice(0, 12)
            : [];
        const sources = Array.isArray(body.sources)
            ? body.sources
                .map((s) => ({
                    label: String(s && s.label ? s.label : '').trim(),
                    url: sanitizeSafeUrl(s && s.url ? s.url : '', false),
                    note: String(s && s.note ? s.note : '').trim(),
                }))
                .filter((s) => s.label && s.url)
                .slice(0, 30)
            : [];
        const faqs = Array.isArray(body.faqs)
            ? body.faqs
                .map((f) => ({
                    question: String(f && f.question ? f.question : '').trim(),
                    answer: String(f && f.answer ? f.answer : '').trim(),
                }))
                .filter((f) => f.question && f.answer)
                .slice(0, 20)
            : [];
        const wordCount = content.split(/\s+/).filter(Boolean).length;
        const readingTime = Number(body.readingTime) > 0 ? Math.round(Number(body.readingTime)) : Math.max(1, Math.ceil(wordCount / 200));
        const nowIso = new Date().toISOString();

        const post = {
            id,
            slug,
            title,
            excerpt,
            content,
            contentHtml,
            keyPoints,
            sources,
            faqs,
            readingTime,
            category,
            featuredImage: sanitizeSafeUrl(body.featuredImage, true),
            featuredImageAlt: String(body.featuredImageAlt || title).trim(),
            author: String(body.author || 'Rahul Raj').trim() || 'Rahul Raj',
            publishedAt: body.publishedAt || nowIso,
            updatedAt: nowIso,
            url: sanitizeSafeUrl(body.url, false),
            published: body.published !== false,
        };

        const posts = readBlogs();
        posts.unshift(post);
        writeBlogs(posts);
        return sendJson(res, 201, { post });
    }

    // PUT /api/admin/posts/:id
    if (req.method === 'PUT' && pathname.startsWith('/api/admin/posts/')) {
        const session = requireAuth(req, res, auth, true);
        if (!session) return;

        const targetId = pathname.slice('/api/admin/posts/'.length);
        let body;
        try {
            body = await readJsonBody(req);
        } catch {
            return sendJson(res, 400, { error: 'Invalid request body.' });
        }

        const posts = readBlogs();
        const idx = posts.findIndex((p) => p.id === targetId);
        if (idx === -1) {
            return sendJson(res, 404, { error: 'Post not found.' });
        }

        const existing = posts[idx];
        const title = body.title !== undefined ? String(body.title).trim() : existing.title;
        const excerpt = body.excerpt !== undefined ? String(body.excerpt).trim() : existing.excerpt;
        if (!title || !excerpt) {
            return sendJson(res, 400, { error: 'Title and excerpt are required.' });
        }

        const sanitizeRichHtml = (html) => {
            return String(html || '')
                .replace(/<script[\s\S]*?>[\s\S]*?<\/script>/gi, '')
                .replace(/<style[\s\S]*?>[\s\S]*?<\/style>/gi, '')
                .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
                .replace(/javascript:/gi, '')
                .replace(/<iframe(?![^>]*src=["']https:\/\/www\.youtube\.com\/embed\/)[^>]*>[\s\S]*?<\/iframe>/gi, '');
        };
        const nextContentHtml = body.contentHtml !== undefined ? sanitizeRichHtml(body.contentHtml) : (existing.contentHtml || '');
        const nextContent = body.content !== undefined
            ? String(body.content).trim()
            : (nextContentHtml ? nextContentHtml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : (existing.content || ''));
        const keyPoints = body.keyPoints !== undefined
            ? (Array.isArray(body.keyPoints) ? body.keyPoints.map((k) => String(k || '').trim()).filter(Boolean).slice(0, 12) : [])
            : (existing.keyPoints || []);
        const sources = body.sources !== undefined
            ? (Array.isArray(body.sources)
                ? body.sources
                    .map((s) => ({
                        label: String(s && s.label ? s.label : '').trim(),
                        url: sanitizeSafeUrl(s && s.url ? s.url : '', false),
                        note: String(s && s.note ? s.note : '').trim(),
                    }))
                    .filter((s) => s.label && s.url)
                    .slice(0, 30)
                : [])
            : (existing.sources || []);
        const faqs = body.faqs !== undefined
            ? (Array.isArray(body.faqs)
                ? body.faqs
                    .map((f) => ({
                        question: String(f && f.question ? f.question : '').trim(),
                        answer: String(f && f.answer ? f.answer : '').trim(),
                    }))
                    .filter((f) => f.question && f.answer)
                    .slice(0, 20)
                : [])
            : (existing.faqs || []);
        const wordCount = nextContent.split(/\s+/).filter(Boolean).length;
        const readingTime = body.readingTime !== undefined && Number(body.readingTime) > 0
            ? Math.round(Number(body.readingTime))
            : (existing.readingTime || Math.max(1, Math.ceil(wordCount / 200)));

        posts[idx] = {
            ...existing,
            title,
            slug: body.slug !== undefined ? slugify(body.slug || title) : existing.slug,
            excerpt,
            content: nextContent,
            contentHtml: nextContentHtml,
            keyPoints,
            sources,
            faqs,
            readingTime,
            category: body.category && ALLOWED_CATEGORIES.has(body.category) ? body.category : existing.category,
            featuredImage: body.featuredImage !== undefined ? sanitizeSafeUrl(body.featuredImage, true) : existing.featuredImage,
            featuredImageAlt: body.featuredImageAlt !== undefined ? String(body.featuredImageAlt).trim() : existing.featuredImageAlt,
            author: body.author !== undefined ? (String(body.author).trim() || 'Rahul Raj') : existing.author,
            updatedAt: new Date().toISOString(),
            url: body.url !== undefined ? sanitizeSafeUrl(body.url, false) : existing.url,
            published: body.published !== undefined ? Boolean(body.published) : existing.published,
        };

        writeBlogs(posts);
        return sendJson(res, 200, { post: posts[idx] });
    }

    // DELETE /api/admin/posts/:id
    if (req.method === 'DELETE' && pathname.startsWith('/api/admin/posts/')) {
        const session = requireAuth(req, res, auth, true);
        if (!session) return;

        const targetId = pathname.slice('/api/admin/posts/'.length);
        const posts = readBlogs();
        const nextPosts = posts.filter((p) => p.id !== targetId);
        if (nextPosts.length === posts.length) {
            return sendJson(res, 404, { error: 'Post not found.' });
        }

        writeBlogs(nextPosts);
        return sendJson(res, 200, { ok: true });
    }

    // POST /api/admin/upload-image
    if (req.method === 'POST' && pathname === '/api/admin/upload-image') {
        const session = requireAuth(req, res, auth, true);
        if (!session) return;

        let body;
        try {
            body = await readJsonBody(req, 7 * 1024 * 1024); // up to ~5MB base64
        } catch (err) {
            return sendJson(res, 400, { error: err.message === 'PAYLOAD_TOO_LARGE' ? 'Image too large (max 5MB).' : 'Invalid request body.' });
        }

        const dataUrl = String(body.dataUrl || '');
        const match = /^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
        if (!match) {
            return sendJson(res, 400, { error: 'Only PNG, JPG, and WEBP images are allowed.' });
        }

        const ext = match[1] === 'jpeg' ? 'jpg' : match[1];
        const buf = Buffer.from(match[2], 'base64');
        if (buf.length > 5 * 1024 * 1024) {
            return sendJson(res, 400, { error: 'Image exceeds 5MB limit.' });
        }

        const safeName = slugify(path.basename(String(body.filename || 'cover'), path.extname(String(body.filename || ''))));
        const finalName = `${Date.now()}-${safeName}.${ext}`;
        const blogMediaDir = path.join(ROOT_DIR, 'media', 'blog');
        if (!fs.existsSync(blogMediaDir)) fs.mkdirSync(blogMediaDir, { recursive: true });
        fs.writeFileSync(path.join(blogMediaDir, finalName), buf);

        return sendJson(res, 201, { path: `media/blog/${finalName}` });
    }

    // POST /api/admin/change-password
    if (req.method === 'POST' && pathname === '/api/admin/change-password') {
        const session = requireAuth(req, res, auth, true);
        if (!session) return;

        let body;
        try {
            body = await readJsonBody(req);
        } catch {
            return sendJson(res, 400, { error: 'Invalid request body.' });
        }

        const currentPassword = String(body.currentPassword || '');
        const newPassword = String(body.newPassword || '');

        if (!verifyPassword(currentPassword, auth.passwordSalt, auth.passwordHash)) {
            return sendJson(res, 401, { error: 'Current password is incorrect.' });
        }

        const strengthErr = validatePasswordStrength(newPassword);
        if (strengthErr) {
            return sendJson(res, 400, { error: strengthErr });
        }

        const { salt, hash } = hashPassword(newPassword);
        auth.passwordSalt = salt;
        auth.passwordHash = hash;
        auth.sessionSecret = crypto.randomBytes(32).toString('hex');
        saveAuth(auth);
        csrfStore.clear();

        // Issue fresh session cookie so current user stays signed in
        const sid = crypto.randomBytes(24).toString('hex');
        const exp = Date.now() + 2 * 60 * 60 * 1000;
        const token = signSession({ sid, email: auth.email, exp }, auth.sessionSecret);
        const newCsrf = getOrCreateCsrf(sid);
        const isHttps = req.headers['x-forwarded-proto'] === 'https';
        const cookieParts = [
            `rahul_admin_sid=${encodeURIComponent(token)}`,
            'HttpOnly',
            'SameSite=Strict',
            'Path=/',
            'Max-Age=7200',
        ];
        if (isHttps) cookieParts.push('Secure');

        return sendJson(
            res,
            200,
            { ok: true, csrfToken: newCsrf, message: 'Password updated successfully.' },
            { 'Set-Cookie': cookieParts.join('; ') }
        );
    }

    return sendJson(res, 404, { error: 'Endpoint not found.' });
});

loadOrInitAuth();
server.listen(PORT, () => {
    console.log(`Portfolio + Secure Admin Server running at http://localhost:${PORT}`);
    console.log(`Admin Dashboard: http://localhost:${PORT}/admin.html`);
});
