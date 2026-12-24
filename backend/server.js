'use strict';

const crypto = require('node:crypto');
const { promisify } = require('node:util');
const express = require('express');
const Database = require('better-sqlite3');
const { rateLimit } = require('express-rate-limit');

const scrypt = promisify(crypto.scrypt);
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || './data';
const fs = require('node:fs');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(require('node:path').join(DATA_DIR, 'striker.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(\`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    recovery_hash TEXT NOT NULL,
    save_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS redeemed_codes (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    PRIMARY KEY (user_id, code)
  );
\`);

const characters = [
  { id: 'isagi', rarity: 'common' },
  { id: 'chigiri', rarity: 'rare' },
  { id: 'nagi', rarity: 'epic' },
  { id: 'bachira', rarity: 'legendary' },
  { id: 'rin', rarity: 'mythic' }
];
const weights = { common: 600, rare: 250, epic: 139, legendary: 10, mythic: 1 };
const defaultSave = () => ({
  v: 1, owned: ['isagi'], equipped: 'isagi', pieces: 0,
  totalWins: 0, winProg: 0, pity: 0, totalSpins: 0,
  baseRates: { ...weights }
});

function cleanSave(raw) {
  let input = {};
  try { input = JSON.parse(raw || '{}'); } catch {}
  const validIds = new Set(characters.map(c => c.id));
  const owned = Array.isArray(input.owned)
    ? [...new Set(input.owned.filter(id => validIds.has(id)))]
    : ['isagi'];
  if (!owned.includes('isagi')) owned.unshift('isagi');
  const equipped = owned.includes(input.equipped) ? input.equipped : 'isagi';
  const number = (v, fallback = 0) => Number.isSafeInteger(v) && v >= 0 ? v : fallback;
  return {
    ...defaultSave(),
    pieces: number(input.pieces),
    totalWins: number(input.totalWins),
    winProg: number(input.winProg) % 5,
    pity: number(input.pity),
    totalSpins: number(input.totalSpins),
    owned,
    equipped
  };
}
function tokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
async function makeHash(value) {
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(value, salt, 64);
  return salt.toString('hex') + ':' + derived.toString('hex');
}
async function verifyHash(value, stored) {
  const [saltHex, hashHex] = String(stored).split(':');
  if (!saltHex || !hashHex) return false;
  const derived = await scrypt(value, Buffer.from(saltHex, 'hex'), 64);
  const expected = Buffer.from(hashHex, 'hex');
  return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}
function setSessionCookie(res, token) {
  const parts = [
    'striker_session=' + encodeURIComponent(token),
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=2592000'
  ];
  if (process.env.NODE_ENV === 'production') parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'striker_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' +
    (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
}
function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const item of raw.split(';')) {
    const i = item.indexOf('=');
    if (i < 0) continue;
    if (item.slice(0, i).trim() === name) {
      try { return decodeURIComponent(item.slice(i + 1).trim()); } catch { return null; }
    }
  }
  return null;
}
function accountPayload(user) {
  return {
    user: { id: user.id, username: user.username },
    save: cleanSave(user.save_json)
  };
}
function getUser(req) {
  const token = readCookie(req, 'striker_session');
  if (!token) return null;
  const row = db.prepare(\`
    SELECT users.* FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  \`).get(tokenHash(token), Date.now());
  return row || null;
}
function requireUser(req, res, next) {
  const user = getUser(req);
  if (!user) return res.status(401).json({ error: 'Please log in.' });
  req.user = user;
  next();
}
function saveUser(userId, save) {
  db.prepare('UPDATE users SET save_json = ? WHERE id = ?')
    .run(JSON.stringify(save), userId);
}
function issueSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .run(tokenHash(token), userId, Date.now() + 30 * 24 * 60 * 60 * 1000);
  setSessionCookie(res, token);
}
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });

app.get('/health', (_req, res) => res.json({ ok: true, service: 'project-striker-account-api' }));
app.get('/api/me', (req, res) => {
  const user = getUser(req);
  res.json(user ? accountPayload(user) : { user: null, save: null });
});

app.post('/api/register', authLimit, async (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
    return res.status(400).json({ error: 'Username must be 3–20 letters, numbers, or underscores.' });
  if (password.length < 8 || password.length > 128)
    return res.status(400).json({ error: 'Password must be 8–128 characters.' });
  if (db.prepare('SELECT 1 FROM users WHERE username = ? COLLATE NOCASE').get(username))
    return res.status(409).json({ error: 'That username is already taken.' });

  const id = crypto.randomUUID();
  const recovery = crypto.randomBytes(6).toString('hex').toUpperCase();
  const [passwordHash, recoveryHash] = await Promise.all([makeHash(password), makeHash(recovery)]);
  try {
    db.prepare('INSERT INTO users (id, username, password_hash, recovery_hash, save_json, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, username, passwordHash, recoveryHash, JSON.stringify(defaultSave()), Date.now());
  } catch {
    return res.status(409).json({ error: 'That username is already taken.' });
  }
  issueSession(res, id);
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  res.status(201).json({ ...accountPayload(user), recovery });
});

app.post('/api/login', authLimit, async (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');
  const user = db.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE').get(username);
  if (!user || !(await verifyHash(password, user.password_hash)))
    return res.status(401).json({ error: 'Incorrect username or password.' });
  issueSession(res, user.id);
  res.json(accountPayload(user));
});

app.post('/api/recover', authLimit, async (req, res) => {
  const username = String(req.body?.username || '').trim();
  const recovery = String(req.body?.recovery || '').trim().toUpperCase();
  const password = String(req.body?.password || '');
  if (password.length < 8 || password.length > 128)
    return res.status(400).json({ error: 'New password must be 8–128 characters.' });
  const user = db.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE').get(username);
  if (!user || !(await verifyHash(recovery, user.recovery_hash)))
    return res.status(401).json({ error: 'Username or recovery code is incorrect.' });
  const passwordHash = await makeHash(password);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passwordHash, user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  issueSession(res, user.id);
  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  res.json(accountPayload(updated));
});

app.post('/api/logout', (req, res) => {
  const token = readCookie(req, 'striker_session');
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash(token));
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.post('/api/redeem', requireUser, (req, res) => {
  const code = String(req.body?.code || '').trim().toUpperCase();
  let configured = {};
  try { configured = JSON.parse(process.env.REDEEM_CODES || '{}'); } catch {}
  const added = Number(configured[code] || 0);
  if (!code || !Number.isSafeInteger(added) || added <= 0)
    return res.status(400).json({ error: 'Invalid redeem code.' });
  try {
    db.prepare('INSERT INTO redeemed_codes (user_id, code) VALUES (?, ?)').run(req.user.id, code);
  } catch {
    return res.status(409).json({ error: 'This code has already been redeemed.' });
  }
  const save = cleanSave(req.user.save_json);
  save.pieces += added;
  saveUser(req.user.id, save);
  res.json({ added, user: { id: req.user.id, username: req.user.username }, save });
});

app.post('/api/spin', requireUser, (req, res) => {
  const count = Math.max(1, Math.min(10, Number(req.body?.n) || 1));
  const save = cleanSave(req.user.save_json);
  const results = [];
  for (let i = 0; i < count; i++) {
    if (save.pieces < 1) break;
    const available = characters.filter(c => !save.owned.includes(c.id));
    if (!available.length) break;
    const availableRarities = [...new Set(available.map(c => c.rarity))];
    const totalWeight = availableRarities.reduce((sum, rarity) => sum + weights[rarity], 0);
    let roll = crypto.randomInt(totalWeight);
    let rarity = availableRarities[0];
    for (const candidate of availableRarities) {
      if (roll < weights[candidate]) { rarity = candidate; break; }
      roll -= weights[candidate];
    }
    const pool = available.filter(c => c.rarity === rarity);
    const chosen = pool[crypto.randomInt(pool.length)];
    save.owned.push(chosen.id);
    save.equipped = chosen.id;
    save.pieces -= 1;
    save.totalSpins += 1;
    save.pity = rarity === 'legendary' || rarity === 'mythic' ? 0 : save.pity + 1;
    results.push({ id: chosen.id, rarity: chosen.rarity });
  }
  saveUser(req.user.id, save);
  res.json({ results, save });
});

app.post('/api/equip', requireUser, (req, res) => {
  const id = String(req.body?.id || '');
  const save = cleanSave(req.user.save_json);
  if (!save.owned.includes(id)) return res.status(400).json({ error: 'You do not own that character.' });
  save.equipped = id;
  saveUser(req.user.id, save);
  res.json({ user: { id: req.user.id, username: req.user.username }, save });
});

setInterval(() => {
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
}, 60 * 60 * 1000).unref();

app.listen(PORT, '0.0.0.0', () => {
  console.log('PROJECT: STRIKER account API listening on ' + PORT);
});
