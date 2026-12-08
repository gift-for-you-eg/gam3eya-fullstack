const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const Database = require('better-sqlite3');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key-in-production';

app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Initialize SQLite Database
const db = new Database(path.join(__dirname, 'gam3eya.db'));
db.pragma('journal_mode = WAL');

db.exec(`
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

// Auth Middleware
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'يرجى تسجيل الدخول أولاً' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (_) {
    return res.status(401).json({ error: 'انتهت صلاحية الجلسة، يرجى تسجيل الدخول مجدداً' });
  }
}

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (name.length < 2 || !email.includes('@') || password.length < 6) {
      return res.status(400).json({ error: 'أدخل اسماً صحيحاً وبريداً إلكترونياً وكلمة مرور (6 أحرف على الأقل)' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res.status(409).json({ error: 'هذا البريد الإلكتروني مسجل بالفعل' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const result = db.prepare('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)').run(name, email, passwordHash);
    const userId = result.lastInsertRowid;

    // Seed a starter circle for the new user
    const starterId = `circle_${Date.now()}`;
    const starterData = {
      id: starterId,
      name: 'جمعية جديدة (1,000 ج.م)',
      installment: 1000,
      startMonth: '2026-12',
      selectedMonthIndex: 0,
      payoutDelivered: {},
      logs: [{ text: 'تم إنشاء حسابك وتجهيز أول جمعية', time: 'الآن' }],
      members: [
        { id: 'm1', name, phone: '', turn: 1, paidMonths: {} },
        { id: 'm2', name: 'مشترك 2', phone: '', turn: 2, paidMonths: {} },
        { id: 'm3', name: 'مشترك 3', phone: '', turn: 3, paidMonths: {} },
        { id: 'm4', name: 'مشترك 4', phone: '', turn: 4, paidMonths: {} }
      ]
    };

    db.prepare('INSERT INTO circles (id, user_id, name, installment, start_month, selected_month_index, data_json) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(starterId, userId, starterData.name, starterData.installment, starterData.startMonth, 0, JSON.stringify(starterData));

    const token = jwt.sign({ id: userId, name, email }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, user: { id: userId, name, email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في السيرفر أثناء التسجيل' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user) {
      return res.status(401).json({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });
    }

    const token = jwt.sign({ id: user.id, name: user.name, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في السيرفر أثناء تسجيل الدخول' });
  }
});

// Get current user
app.get('/api/auth/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// Get all circles for logged-in user
app.get('/api/circles', authMiddleware, (req, res) => {
  const rows = db.prepare('SELECT data_json FROM circles WHERE user_id = ? ORDER BY updated_at DESC').all(req.user.id);
  const circles = rows.map((r) => JSON.parse(r.data_json));
  res.json({ circles });
});

// Create or update a circle for logged-in user
app.put('/api/circles/:id', authMiddleware, (req, res) => {
  const circle = req.body;
  if (!circle || !circle.id || !circle.name) {
    return res.status(400).json({ error: 'بيانات الجمعية غير مكتملة' });
  }

  const existing = db.prepare('SELECT user_id FROM circles WHERE id = ?').get(req.params.id);
  if (existing && existing.user_id !== req.user.id) {
    return res.status(403).json({ error: 'غير مصرح لك بتعديل هذه الجمعية' });
  }

  const json = JSON.stringify(circle);
  if (existing) {
    db.prepare(`UPDATE circles SET name = ?, installment = ?, start_month = ?, selected_month_index = ?, data_json = ?, updated_at = datetime('now') WHERE id = ? AND user_id = ?`)
      .run(circle.name, circle.installment, circle.startMonth || '2026-12', circle.selectedMonthIndex || 0, json, req.params.id, req.user.id);
  } else {
    db.prepare(`INSERT INTO circles (id, user_id, name, installment, start_month, selected_month_index, data_json) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(req.params.id, req.user.id, circle.name, circle.installment, circle.startMonth || '2026-12', circle.selectedMonthIndex || 0, json);
  }

  res.json({ ok: true });
});

// Delete a circle for logged-in user
app.delete('/api/circles/:id', authMiddleware, (req, res) => {
  db.prepare('DELETE FROM circles WHERE id = ? AND user_id = ?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`Gam3eya Server running on http://localhost:${PORT}`);
});
