const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key-in-production';

app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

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

async function dbUpsertCircle(circle, userId) {
  const json = JSON.stringify(circle);
  if (pgPool) {
    const existing = await pgPool.query('SELECT user_id FROM circles WHERE id = $1', [circle.id]);
    if (existing.rows[0] && existing.rows[0].user_id !== userId) return false;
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
  if (existing && existing.user_id !== userId) return false;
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
        { id: 'm1', name, phone: '', share: 1, turn: 1, trackToken: 'tk_' + Math.random().toString(36).slice(2, 10), paidMonths: {} },
        { id: 'm2', name: 'مشترك 2', phone: '', share: 1, turn: 2, trackToken: 'tk_' + Math.random().toString(36).slice(2, 10), paidMonths: {} },
        { id: 'm3', name: 'مشترك 3', phone: '', share: 1, turn: 3, trackToken: 'tk_' + Math.random().toString(36).slice(2, 10), paidMonths: {} },
        { id: 'm4', name: 'مشترك 4', phone: '', share: 1, turn: 4, trackToken: 'tk_' + Math.random().toString(36).slice(2, 10), paidMonths: {} }
      ]
    };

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
    const ok = await dbUpsertCircle(circle, req.user.id);
    if (!ok) return res.status(403).json({ error: 'غير مصرح لك بتعديل هذه الجمعية' });
    res.json({ ok: true });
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

// Public Read-Only Member Tracking Endpoint (masks other members' phones)
app.get('/api/track/:token', async (req, res) => {
  try {
    const token = String(req.params.token || '').trim();
    if (!token) return res.status(404).json({ error: 'رابط غير صالح' });
    const circles = await dbGetAllCircles();
    for (const c of circles) {
      const target = (c.members || []).find((m) => m.trackToken === token);
      if (target) {
        const sanitized = {
          ...c,
          members: c.members.map((m) => ({
            ...m,
            phone: m.id === target.id ? m.phone : '',
            trackToken: undefined
          }))
        };
        return res.json({ circle: sanitized, memberId: target.id });
      }
    }
    return res.status(404).json({ error: 'رابط المتابعة غير موجود أو منتهي' });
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
