const express = require('express');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key-in-production';

app.disable('x-powered-by');

// Security headers. The page loads Chart.js, lucide and canvas-confetti from
// public CDNs, so those two hosts stay allowed; everything else is same-origin.
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; '));
  next();
});

// Only our own site may read the API from a browser. Requests with no Origin
// header (the page itself, curl, member links opened directly) still pass.
const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || 'https://gam3eyti.up.railway.app')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) return callback(null, true);
    return callback(null, false);
  },
}));
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Member access codes
// Alphabet has no look-alike characters (no 0/O/1/I/L) so a code can be read
// out on WhatsApp and typed back without mistakes.
// ---------------------------------------------------------------------------
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const CODE_LENGTH = 8;

function randomCode() {
  const bytes = crypto.randomBytes(CODE_LENGTH);
  let out = '';
  for (let i = 0; i < CODE_LENGTH; i++) out += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  return out;
}

function normalizeCode(raw) {
  return String(raw || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

// Codes already taken by other circles. `skip` leaves out the circle being
// written (or one member of it), so a member's own code never counts as a
// collision with itself.
function collectUsedCodes(circles, skip) {
  const used = new Set();
  for (const c of circles) {
    const skipCircle = skip && skip.circleId === c.id && !skip.memberId;
    if (skipCircle) continue;
    for (const m of c.members || []) {
      if (skip && skip.memberId && skip.circleId === c.id && skip.memberId === m.id) continue;
      if (m.memberCode) used.add(m.memberCode);
    }
  }
  return used;
}

function uniqueCode(used) {
  for (let i = 0; i < 50; i++) {
    const code = randomCode();
    if (!used.has(code)) return code;
  }
  // Practically unreachable; keep growing the code rather than looping forever.
  let code = randomCode();
  while (used.has(code)) code += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
  return code;
}

function getShare(m) {
  const sh = Number(m && m.share);
  return Number.isFinite(sh) && sh > 0 ? sh : 1;
}

function isPaidForPeriod(member, index) {
  const raw = member && member.paidMonths ? member.paidMonths[index] : null;
  if (!raw) return false;
  if (typeof raw === 'object') return Boolean(raw.paid);
  return Boolean(raw);
}

// Give every member a code, keeping the ones they already have. Only a missing,
// malformed or duplicated code is replaced. Returns true when it wrote.
function ensureMemberCodes(circle, usedCodes) {
  const used = usedCodes || new Set();
  let changed = false;
  for (const m of circle.members || []) {
    const current = typeof m.memberCode === 'string' ? m.memberCode : '';
    const valid = /^[A-Z0-9]{6,16}$/.test(current);
    if (valid && !used.has(current)) {
      used.add(current);
      continue;
    }
    m.memberCode = uniqueCode(used);
    used.add(m.memberCode);
    changed = true;
  }
  return changed;
}

// Everything a member is allowed to see about their own place in the circle.
// Deliberately built field by field: no other member's name, phone, amount or
// payment ever enters this object.
function buildMemberView(circle, member) {
  const members = circle.members || [];
  const totalPeriods = members.length;
  const currentPeriodIndex = Math.max(0, Math.min(Number(circle.selectedMonthIndex) || 0, Math.max(0, totalPeriods - 1)));
  const paidPeriods = [];
  for (let i = 0; i < totalPeriods; i++) {
    if (isPaidForPeriod(member, i)) paidPeriods.push(i);
  }
  const turn = Number(member.turn) || 0;
  return {
    circle: {
      name: circle.name,
      installment: circle.installment,
      frequency: circle.frequency || 'monthly',
      startMonth: circle.startMonth,
      totalPeriods,
      currentPeriodIndex
    },
    member: {
      name: member.name,
      turn,
      share: getShare(member),
      installmentDue: Math.round((Number(circle.installment) || 0) * getShare(member)),
      payoutPeriodIndex: Math.max(0, turn - 1),
      paidThisPeriod: paidPeriods.includes(currentPeriodIndex),
      paidPeriods,
      periodsLeft: Math.max(0, totalPeriods - (currentPeriodIndex + 1)),
      periodsUntilPayout: Math.max(0, turn - 1 - currentPeriodIndex)
    }
  };
}

function findMemberByCode(circles, code) {
  const wanted = normalizeCode(code);
  if (!wanted) return null;
  for (const c of circles) {
    for (const m of c.members || []) {
      if (m.memberCode && m.memberCode === wanted) return { circle: c, member: m };
    }
  }
  return null;
}

function findMemberByTrackToken(circles, token) {
  const wanted = String(token || '').trim();
  if (!wanted) return null;
  for (const c of circles) {
    for (const m of c.members || []) {
      if (m.trackToken && m.trackToken === wanted) return { circle: c, member: m };
    }
  }
  return null;
}

// Simple brute-force guard for the public code lookup.
const codeAttempts = new Map();
const CODE_WINDOW_MS = 10 * 60 * 1000;
const CODE_MAX_FAILS = 30;

function codeLookupBlocked(ip) {
  const rec = codeAttempts.get(ip);
  if (!rec) return false;
  if (Date.now() - rec.firstAt > CODE_WINDOW_MS) {
    codeAttempts.delete(ip);
    return false;
  }
  return rec.fails >= CODE_MAX_FAILS;
}

function noteCodeFailure(ip) {
  const rec = codeAttempts.get(ip);
  if (!rec || Date.now() - rec.firstAt > CODE_WINDOW_MS) {
    codeAttempts.set(ip, { fails: 1, firstAt: Date.now() });
  } else {
    rec.fails += 1;
  }
}

// Database Abstraction: PostgreSQL when DATABASE_URL is set, SQLite fallback locally
let pgPool = null;
let sqliteDb = null;

async function initDb() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    pgPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }
    });
    await pgPool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS circles (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        installment INTEGER NOT NULL,
        start_month TEXT NOT NULL,
        selected_month_index INTEGER DEFAULT 0,
        data_json TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT NOW()
      );
    `);
    console.log('Connected to PostgreSQL database');
  } else {
    const Database = require('better-sqlite3');
    sqliteDb = new Database(path.join(__dirname, 'gam3eya.db'));
    sqliteDb.pragma('journal_mode = WAL');
    sqliteDb.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT DEFAULT (datetime('now'))
      );
      CREATE TABLE IF NOT EXISTS circles (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        installment INTEGER NOT NULL,
        start_month TEXT NOT NULL,
        selected_month_index INTEGER DEFAULT 0,
        data_json TEXT NOT NULL,
        updated_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
    `);
    console.log('Connected to local SQLite database');
  }
}

async function dbGetUserByEmail(email) {
  if (pgPool) {
    const res = await pgPool.query('SELECT * FROM users WHERE email = $1', [email]);
    return res.rows[0] || null;
  }
  return sqliteDb.prepare('SELECT * FROM users WHERE email = ?').get(email) || null;
}

async function dbCreateUser(name, email, passwordHash) {
  if (pgPool) {
    const res = await pgPool.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id',
      [name, email, passwordHash]
    );
    return res.rows[0].id;
  }
  const res = sqliteDb.prepare('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)').run(name, email, passwordHash);
  return res.lastInsertRowid;
}

async function dbGetCirclesByUser(userId) {
  if (pgPool) {
    const res = await pgPool.query('SELECT data_json FROM circles WHERE user_id = $1 ORDER BY updated_at DESC', [userId]);
    return res.rows.map((r) => JSON.parse(r.data_json));
  }
  const rows = sqliteDb.prepare('SELECT data_json FROM circles WHERE user_id = ? ORDER BY updated_at DESC').all(userId);
  return rows.map((r) => JSON.parse(r.data_json));
}

async function dbGetAllCircles() {
  if (pgPool) {
    const res = await pgPool.query('SELECT data_json FROM circles');
    return res.rows.map((r) => JSON.parse(r.data_json));
  }
  return sqliteDb.prepare('SELECT data_json FROM circles').all().map((r) => JSON.parse(r.data_json));
}

async function dbGetCircleOwnedBy(circleId, userId) {
  if (pgPool) {
    const res = await pgPool.query('SELECT data_json, user_id FROM circles WHERE id = $1', [circleId]);
    const row = res.rows[0];
    if (!row || Number(row.user_id) !== Number(userId)) return null;
    return JSON.parse(row.data_json);
  }
  const row = sqliteDb.prepare('SELECT data_json, user_id FROM circles WHERE id = ?').get(circleId);
  if (!row || Number(row.user_id) !== Number(userId)) return null;
  return JSON.parse(row.data_json);
}

async function dbUpsertCircle(circle, userId) {
  const json = JSON.stringify(circle);
  if (pgPool) {
    const existing = await pgPool.query('SELECT user_id FROM circles WHERE id = $1', [circle.id]);
    if (existing.rows[0] && Number(existing.rows[0].user_id) !== Number(userId)) return false;
    await pgPool.query(
      `INSERT INTO circles (id, user_id, name, installment, start_month, selected_month_index, data_json, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         installment = EXCLUDED.installment,
         start_month = EXCLUDED.start_month,
         selected_month_index = EXCLUDED.selected_month_index,
         data_json = EXCLUDED.data_json,
         updated_at = NOW()`,
      [circle.id, userId, circle.name, circle.installment, circle.startMonth || '2026-12', circle.selectedMonthIndex || 0, json]
    );
    return true;
  }
  const existing = sqliteDb.prepare('SELECT user_id FROM circles WHERE id = ?').get(circle.id);
  if (existing && Number(existing.user_id) !== Number(userId)) return false;
  if (existing) {
    sqliteDb.prepare(`UPDATE circles SET name = ?, installment = ?, start_month = ?, selected_month_index = ?, data_json = ?, updated_at = datetime('now') WHERE id = ? AND user_id = ?`)
      .run(circle.name, circle.installment, circle.startMonth || '2026-12', circle.selectedMonthIndex || 0, json, circle.id, userId);
  } else {
    sqliteDb.prepare(`INSERT INTO circles (id, user_id, name, installment, start_month, selected_month_index, data_json) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(circle.id, userId, circle.name, circle.installment, circle.startMonth || '2026-12', circle.selectedMonthIndex || 0, json);
  }
  return true;
}

async function dbDeleteCircle(circleId, userId) {
  if (pgPool) {
    await pgPool.query('DELETE FROM circles WHERE id = $1 AND user_id = $2', [circleId, userId]);
  } else {
    sqliteDb.prepare('DELETE FROM circles WHERE id = ? AND user_id = ?').run(circleId, userId);
  }
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'يرجى تسجيل الدخول أولاً' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (_) {
    return res.status(401).json({ error: 'انتهت صلاحية الجلسة، يرجى تسجيل الدخول مجدداً' });
  }
}

app.post('/api/auth/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (name.length < 2 || !email.includes('@') || password.length < 6) {
      return res.status(400).json({ error: 'أدخل اسماً صحيحاً وبريداً إلكترونياً وكلمة مرور (6 أحرف على الأقل)' });
    }
    const existing = await dbGetUserByEmail(email);
    if (existing) {
      return res.status(409).json({ error: 'هذا البريد الإلكتروني مسجل بالفعل' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const userId = await dbCreateUser(name, email, passwordHash);

    const starterId = `circle_${Date.now()}`;
    const starterData = {
      id: starterId,
      name: 'جمعية جديدة (1,000 ج.م)',
      installment: 1000,
      startMonth: '2026-12',
      frequency: 'monthly',
      selectedMonthIndex: 0,
      payoutDelivered: {},
      logs: [{ text: 'تم إنشاء حسابك وتجهيز أول جمعية', time: 'الآن' }],
      members: [
        { id: 'm1', name, phone: '', share: 1, turn: 1, memberCode: randomCode(), trackToken: 'tk_' + crypto.randomBytes(5).toString('hex'), paidMonths: {} },
        { id: 'm2', name: 'مشترك 2', phone: '', share: 1, turn: 2, memberCode: randomCode(), trackToken: 'tk_' + crypto.randomBytes(5).toString('hex'), paidMonths: {} },
        { id: 'm3', name: 'مشترك 3', phone: '', share: 1, turn: 3, memberCode: randomCode(), trackToken: 'tk_' + crypto.randomBytes(5).toString('hex'), paidMonths: {} },
        { id: 'm4', name: 'مشترك 4', phone: '', share: 1, turn: 4, memberCode: randomCode(), trackToken: 'tk_' + crypto.randomBytes(5).toString('hex'), paidMonths: {} }
      ]
    };
    ensureMemberCodes(starterData);

    await dbUpsertCircle(starterData, userId);
    const token = jwt.sign({ id: userId, name, email }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, user: { id: userId, name, email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في السيرفر أثناء التسجيل' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = await dbGetUserByEmail(email);
    if (!user) return res.status(401).json({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });

    const token = jwt.sign({ id: user.id, name: user.name, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في السيرفر أثناء تسجيل الدخول' });
  }
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

app.get('/api/circles', authMiddleware, async (req, res) => {
  try {
    const circles = await dbGetCirclesByUser(req.user.id);
    // Older circles predate member codes: give those members one now and save.
    for (const circle of circles) {
      if (ensureMemberCodes(circle, collectUsedCodes(circles, { circleId: circle.id }))) {
        await dbUpsertCircle(circle, req.user.id);
      }
    }
    res.json({ circles });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'تعذر تحميل الجمعيات' });
  }
});

app.put('/api/circles/:id', authMiddleware, async (req, res) => {
  try {
    const circle = req.body;
    if (!circle || !circle.id || !circle.name) {
      return res.status(400).json({ error: 'بيانات الجمعية غير مكتملة' });
    }
    if (circle.id !== req.params.id) {
      return res.status(400).json({ error: 'معرّف الجمعية غير متطابق' });
    }
    // The client never has to invent codes: the server assigns any missing one
    // and returns the saved circle so the browser shows the same codes.
    const all = await dbGetAllCircles();
    ensureMemberCodes(circle, collectUsedCodes(all, { circleId: circle.id }));
    const ok = await dbUpsertCircle(circle, req.user.id);
    if (!ok) return res.status(403).json({ error: 'غير مصرح لك بتعديل هذه الجمعية' });
    res.json({ ok: true, circle });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'تعذر حفظ الجمعية' });
  }
});

app.delete('/api/circles/:id', authMiddleware, async (req, res) => {
  try {
    await dbDeleteCircle(req.params.id, req.user.id);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'تعذر حذف الجمعية' });
  }
});

// Regenerate one member's code (organizer only). The old code stops working.
app.post('/api/circles/:id/members/:memberId/regenerate-code', authMiddleware, async (req, res) => {
  try {
    const circle = await dbGetCircleOwnedBy(req.params.id, req.user.id);
    if (!circle) return res.status(404).json({ error: 'الجمعية غير موجودة' });
    const member = (circle.members || []).find((m) => m.id === req.params.memberId);
    if (!member) return res.status(404).json({ error: 'المشترك غير موجود' });

    const all = await dbGetAllCircles();
    const used = collectUsedCodes(all, { circleId: circle.id, memberId: member.id });
    const code = uniqueCode(used);
    member.memberCode = code;

    const ok = await dbUpsertCircle(circle, req.user.id);
    if (!ok) return res.status(403).json({ error: 'غير مصرح لك بتعديل هذه الجمعية' });
    res.json({ ok: true, code, memberId: member.id, circle });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'تعذر تجديد الكود' });
  }
});

// Member view by personal code. Returns ONLY that member's own data.
app.get('/api/member/:code', async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (codeLookupBlocked(ip)) {
      return res.status(429).json({ error: 'محاولات كثيرة، جرّب تاني بعد شوية' });
    }
    const code = normalizeCode(req.params.code);
    if (code.length < 6) {
      noteCodeFailure(ip);
      return res.status(404).json({ error: 'الكود غير صحيح، اسأل المنظم عن كودك' });
    }
    const circles = await dbGetAllCircles();
    const hit = findMemberByCode(circles, code);
    if (!hit) {
      noteCodeFailure(ip);
      return res.status(404).json({ error: 'الكود غير صحيح، اسأل المنظم عن كودك' });
    }
    codeAttempts.delete(ip);
    res.json(buildMemberView(hit.circle, hit.member));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'تعذر تحميل بياناتك' });
  }
});

// Old member links (?track=tk_...) keep working, but now they return the same
// own-data-only payload instead of the whole circle.
app.get('/api/track/:token', async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');
    const circles = await dbGetAllCircles();
    const hit = findMemberByTrackToken(circles, req.params.token);
    if (!hit) return res.status(404).json({ error: 'رابط المتابعة غير موجود أو منتهي' });
    res.json(buildMemberView(hit.circle, hit.member));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'تعذر تحميل بيانات المتابعة' });
  }
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Gam3eya Server running on http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Database initialization failed:', err);
    process.exit(1);
  });
