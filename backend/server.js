'use strict';

const crypto = require('node:crypto');
const { promisify } = require('node:util');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');

const scrypt = promisify(crypto.scrypt);
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

const PORT = Number(process.env.PORT || 3000);
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  throw new Error('Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in the server environment.');
}
const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }
});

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

function cleanSave(input) {
  input = input && typeof input === 'object' ? input : {};
  const valid = new Set(characters.map(c => c.id));
  const owned = Array.isArray(input.owned)
    ? [...new Set(input.owned.filter(id => valid.has(id)))] : ['isagi'];
  if (!owned.includes('isagi')) owned.unshift('isagi');
  const safeInt = (v, fallback = 0) =>
    Number.isSafeInteger(v) && v >= 0 ? Math.min(v, 1000000000) : fallback;
  return {
    ...defaultSave(),
    owned,
    equipped: owned.includes(input.equipped) ? input.equipped : 'isagi',
    pieces: safeInt(input.pieces),
    totalWins: safeInt(input.totalWins),
    winProg: safeInt(input.winProg) % 5,
    pity: safeInt(input.pity),
    totalSpins: safeInt(input.totalSpins)
  };
}
const hashToken = value => crypto.createHash('sha256').update(value).digest('hex');
async function makeHash(value) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(value, salt, 64);
  return salt.toString('hex') + ':' + key.toString('hex');
}
async function verifyHash(value, stored) {
  const [saltHex, keyHex] = String(stored || '').split(':');
  if (!saltHex || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = await scrypt(value, Buffer.from(saltHex, 'hex'), 64);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}
function authEmail(username) {
  return username.toLowerCase() + '@accounts.projectstriker.invalid';
}
function setCookie(res, token) {
  const parts = [
    'striker_session=' + encodeURIComponent(token), 'Path=/', 'HttpOnly',
    'SameSite=Lax', 'Max-Age=2592000'
  ];
  if (process.env.NODE_ENV === 'production') parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}
function clearCookie(res) {
  res.setHeader('Set-Cookie', 'striker_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' +
    (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
}
function cookie(req) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === 'striker_session') {
      try { return decodeURIComponent(part.slice(i + 1).trim()); } catch { return null; }
    }
  }
  return null;
}
async function issueSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expires = new Date(Date.now() + 30 * 86400000).toISOString();
  const { error } = await supabase.from('player_sessions')
    .insert({ token_hash: hashToken(token), user_id: userId, expires_at: expires });
  if (error) throw error;
  setCookie(res, token);
}
async function currentUser(req) {
  const token = cookie(req);
  if (!token) return null;
  const { data: session, error } = await supabase.from('player_sessions')
    .select('user_id').eq('token_hash', hashToken(token))
    .gt('expires_at', new Date().toISOString()).maybeSingle();
  if (error || !session) return null;
  const [{ data: profile, error: pErr }, { data: saveRow, error: sErr }] = await Promise.all([
    supabase.from('player_profiles').select('id,username,recovery_hash').eq('id', session.user_id).maybeSingle(),
    supabase.from('player_saves').select('save_data').eq('user_id', session.user_id).maybeSingle()
  ]);
  if (pErr || sErr || !profile) return null;
  return { profile, save: cleanSave(saveRow?.save_data) };
}
function accountPayload(account) {
  return { user: { id: account.profile.id, username: account.profile.username }, save: account.save };
}
async function requireUser(req, res, next) {
  try {
    req.account = await currentUser(req);
    if (!req.account) return res.status(401).json({ error: 'Please log in.' });
    next();
  } catch {
    res.status(500).json({ error: 'Account service unavailable.' });
  }
}
async function storeSave(userId, save) {
  const { error } = await supabase.from('player_saves').upsert({
    user_id: userId, save_data: cleanSave(save), updated_at: new Date().toISOString()
  }, { onConflict: 'user_id' });
  if (error) throw error;
}
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false });

app.get('/health', (_req, res) => res.json({ ok: true, service: 'project-striker-supabase-api' }));
app.get('/api/me', async (req, res) => {
  try {
    const account = await currentUser(req);
    res.json(account ? accountPayload(account) : { user: null, save: null });
  } catch {
    res.status(500).json({ error: 'Account service unavailable.' });
  }
});

app.post('/api/register', authLimit, async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
      return res.status(400).json({ error: 'Username must be 3–20 letters, numbers, or underscores.' });
    if (password.length < 8 || password.length > 128)
      return res.status(400).json({ error: 'Password must be 8–128 characters.' });

    const recovery = crypto.randomBytes(6).toString('hex').toUpperCase();
    const recoveryHash = await makeHash(recovery);
    const { data: created, error: createError } = await supabase.auth.admin.createUser({
      email: authEmail(username), password, email_confirm: true,
      user_metadata: { username }
    });
    if (createError || !created?.user) {
      const msg = String(createError?.message || '');
      return res.status(409).json({ error: /already|registered|exists/i.test(msg) ? 'That username is already taken.' : 'Could not create account. Please try again.' });
    }
    const id = created.user.id;
    const [{ error: pError }, { error: sError }] = await Promise.all([
      supabase.from('player_profiles').insert({ id, username, recovery_hash: recoveryHash }),
      supabase.from('player_saves').insert({ user_id: id, save_data: defaultSave() })
    ]);
    if (pError || sError) {
      await supabase.auth.admin.deleteUser(id);
      return res.status(500).json({ error: 'Could not finish account setup.' });
    }
    await issueSession(res, id);
    const account = { profile: { id, username }, save: defaultSave() };
    res.status(201).json({ ...accountPayload(account), recovery });
  } catch {
    res.status(500).json({ error: 'Account service unavailable.' });
  }
});

app.post('/api/login', authLimit, async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
      return res.status(401).json({ error: 'Incorrect username or password.' });
    const { data: profile, error } = await supabase.from('player_profiles')
      .select('id,username').ilike('username', username).maybeSingle();
    if (error || !profile) return res.status(401).json({ error: 'Incorrect username or password.' });
    const { error: loginError } = await supabase.auth.signInWithPassword({
      email: authEmail(profile.username), password
    });
    if (loginError) return res.status(401).json({ error: 'Incorrect username or password.' });
    const { data: saveRow, error: saveError } = await supabase.from('player_saves')
      .select('save_data').eq('user_id', profile.id).maybeSingle();
    if (saveError) return res.status(500).json({ error: 'Could not load cloud save.' });
    await issueSession(res, profile.id);
    res.json({ user: { id: profile.id, username: profile.username }, save: cleanSave(saveRow?.save_data) });
  } catch {
    res.status(500).json({ error: 'Account service unavailable.' });
  }
});

app.post('/api/recover', authLimit, async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const recovery = String(req.body?.recovery || '').trim().toUpperCase();
    const password = String(req.body?.password || '');
    if (password.length < 8 || password.length > 128)
      return res.status(400).json({ error: 'New password must be 8–128 characters.' });
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username))
      return res.status(401).json({ error: 'Username or recovery code is incorrect.' });
    const { data: profile, error } = await supabase.from('player_profiles')
      .select('id,username,recovery_hash').ilike('username', username).maybeSingle();
    if (error || !profile || !(await verifyHash(recovery, profile.recovery_hash)))
      return res.status(401).json({ error: 'Username or recovery code is incorrect.' });
    const { error: updateError } = await supabase.auth.admin.updateUserById(profile.id, { password });
    if (updateError) return res.status(500).json({ error: 'Could not reset password.' });
    await supabase.from('player_sessions').delete().eq('user_id', profile.id);
    await issueSession(res, profile.id);
    const { data: saveRow } = await supabase.from('player_saves')
      .select('save_data').eq('user_id', profile.id).maybeSingle();
    res.json({ user: { id: profile.id, username: profile.username }, save: cleanSave(saveRow?.save_data) });
  } catch {
    res.status(500).json({ error: 'Account service unavailable.' });
  }
});

app.post('/api/logout', async (req, res) => {
  try {
    const token = cookie(req);
    if (token) await supabase.from('player_sessions').delete().eq('token_hash', hashToken(token));
    clearCookie(res);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Could not log out.' });
  }
});

app.post('/api/redeem', requireUser, async (req, res) => {
  try {
    const code = String(req.body?.code || '').trim().toUpperCase();
    let configured = {};
    try { configured = JSON.parse(process.env.REDEEM_CODES || '{}'); } catch {}
    const added = Number(configured[code] || 0);
    if (!code || !Number.isSafeInteger(added) || added <= 0)
      return res.status(400).json({ error: 'Invalid redeem code.' });
    const { error: redeemError } = await supabase.from('player_redeemed_codes')
      .insert({ user_id: req.account.profile.id, code });
    if (redeemError) return res.status(409).json({ error: 'This code has already been redeemed.' });
    const save = req.account.save;
    save.pieces += added;
    await storeSave(req.account.profile.id, save);
    res.json({ added, ...accountPayload({ profile: req.account.profile, save }) });
  } catch {
    res.status(500).json({ error: 'Could not redeem code.' });
  }
});

app.post('/api/spin', requireUser, async (req, res) => {
  try {
    const count = Math.max(1, Math.min(10, Number(req.body?.n) || 1));
    const save = req.account.save;
    const results = [];
    for (let i = 0; i < count; i++) {
      if (save.pieces < 1) break;
      const available = characters.filter(c => !save.owned.includes(c.id));
      if (!available.length) break;
      const rarities = [...new Set(available.map(c => c.rarity))];
      const total = rarities.reduce((sum, rarity) => sum + weights[rarity], 0);
      let roll = crypto.randomInt(total);
      let rarity = rarities[0];
      for (const candidate of rarities) {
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
    await storeSave(req.account.profile.id, save);
    res.json({ results, save });
  } catch {
    res.status(500).json({ error: 'Spin failed. Please try again.' });
  }
});

app.post('/api/equip', requireUser, async (req, res) => {
  try {
    const id = String(req.body?.id || '');
    const save = req.account.save;
    if (!save.owned.includes(id)) return res.status(400).json({ error: 'You do not own that character.' });
    save.equipped = id;
    await storeSave(req.account.profile.id, save);
    res.json({ user: { id: req.account.profile.id, username: req.account.profile.username }, save });
  } catch {
    res.status(500).json({ error: 'Could not equip character.' });
  }
});

app.listen(PORT, '0.0.0.0', () => console.log('PROJECT: STRIKER Supabase API listening on ' + PORT));
