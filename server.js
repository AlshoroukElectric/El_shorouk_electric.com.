const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'store.json');

if (!ADMIN_PASSWORD || !SESSION_SECRET) {
  console.error('Set ADMIN_PASSWORD and SESSION_SECRET environment variables before starting.');
  process.exit(1);
}

fs.mkdirSync(DATA_DIR, { recursive: true });
app.set('trust proxy', 1);
app.use(express.json({ limit: '8mb' }));
app.use(session({
  name: 'shgroup.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'محاولات كثيرة. حاول بعد 15 دقيقة.' }
});

function readStore() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { return { products: null, categories: null }; }
}
function writeStore(data) {
  const temp = DATA_FILE + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(temp, DATA_FILE);
}
function requireAdmin(req, res, next) {
  if (req.session && req.session.isAdmin === true) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

app.post('/api/login', loginLimiter, (req, res) => {
  const password = String(req.body?.password || '');
  if (password.length > 200 || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'تعذر بدء الجلسة' });
    req.session.isAdmin = true;
    return req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: 'تعذر حفظ الجلسة' });
      res.json({ ok: true });
    });
  });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('shgroup.sid', { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' });
    res.json({ ok: true });
  });
});

const VISITS_FILE = path.join(DATA_DIR, 'visits.json');
function readVisits() {
  try { return Number(JSON.parse(fs.readFileSync(VISITS_FILE, 'utf8')).count) || 0; }
  catch { return 0; }
}
app.get('/api/me', (req, res) => res.json({ admin: !!(req.session && req.session.isAdmin) }));
app.post('/api/visit', (req, res) => {
  try { fs.writeFileSync(VISITS_FILE, JSON.stringify({ count: readVisits() + 1 })); } catch {}
  res.json({ ok: true });
});
app.get('/api/visitors', requireAdmin, (req, res) => res.json({ count: readVisits() }));

app.get('/api/store', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(readStore());
});
app.put('/api/store', requireAdmin, (req, res) => {
  const { products, categories } = req.body || {};
  if (!Array.isArray(products) || !Array.isArray(categories) || products.length > 2000 || categories.length > 300) {
    return res.status(400).json({ error: 'Invalid store data' });
  }
  try {
    const updatedAt = new Date().toISOString();
    writeStore({ products, categories, updatedAt });
    res.json({ ok: true, updatedAt });
  } catch (error) {
    console.error('Store save failed:', error);
    res.status(500).json({ error: 'Save failed' });
  }
});

app.use(express.static(path.join(__dirname, 'public')));
app.get(/.*/, (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => console.log(`Sh Group site listening on port ${PORT}`));
