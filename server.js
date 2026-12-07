require('dotenv').config({ path: ['.env.development.local', '.env'] });
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const ipaddr = require('ipaddr.js');
const path = require('node:path');
const fs = require('node:fs');

const app = express();
const dbPath = process.env.DATABASE_PATH || './data/raiden.sqlite';
fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
const db = new DatabaseSync(dbPath);
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, must_change INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS services (id INTEGER PRIMARY KEY, category_id INTEGER NOT NULL REFERENCES categories(id) ON DELETE CASCADE, name TEXT NOT NULL, type TEXT NOT NULL, target TEXT NOT NULL, port INTEGER, expected_status INTEGER, keyword TEXT NOT NULL DEFAULT '', timeout INTEGER NOT NULL DEFAULT 5000, interval_seconds INTEGER NOT NULL DEFAULT 30, allow_private INTEGER NOT NULL DEFAULT 0, paused INTEGER NOT NULL DEFAULT 0, sort_order INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'unknown', failures INTEGER NOT NULL DEFAULT 0, latency INTEGER, last_check INTEGER, up_since INTEGER, down_since INTEGER);
CREATE TABLE IF NOT EXISTS checks (id INTEGER PRIMARY KEY, service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE, checked_at INTEGER NOT NULL, success INTEGER NOT NULL, latency INTEGER);
CREATE INDEX IF NOT EXISTS checks_service_time ON checks(service_id,checked_at);
CREATE TABLE IF NOT EXISTS daily_checks (service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE, day TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0, successful INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(service_id,day));
CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, service_id INTEGER REFERENCES services(id) ON DELETE SET NULL, service_name TEXT NOT NULL, started INTEGER NOT NULL, resolved INTEGER);
CREATE TABLE IF NOT EXISTS notices (id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL);
`);
const q = (sql, ...params) => db.prepare(sql).all(...params);
const one = (sql, ...params) => db.prepare(sql).get(...params);
const run = (sql, ...params) => db.prepare(sql).run(...params);
const now = () => Date.now();
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const bool = v => v === true || v === 1 || v === '1';
if (!one('SELECT id FROM admins LIMIT 1') && process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  if (process.env.ADMIN_PASSWORD.length < 12) throw new Error('ADMIN_PASSWORD must contain at least 12 characters');
  run('INSERT INTO admins(username,password_hash) VALUES (?,?)', process.env.ADMIN_USERNAME, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12));
}
if (!one('SELECT id FROM admins LIMIT 1')) console.warn('Admin login is disabled until ADMIN_USERNAME and ADMIN_PASSWORD are configured.');
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", 'https://fonts.googleapis.com'], fontSrc: ["'self'", 'https://fonts.gstatic.com'], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'self'"] } } }));
app.use(express.json({ limit: '16kb' }));
app.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Try again later.' } });
function session(req) {
  const token = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('raiden_session='))?.slice(15);
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  return one('SELECT admins.id, admins.username, admins.must_change FROM sessions JOIN admins ON admins.id=sessions.admin_id WHERE token_hash=? AND expires>?', hash(token), now());
}
function sameOrigin(req, res, next) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (req.get('x-requested-with') !== 'RaidenStatus' || !origin) return res.status(403).json({ error: 'Invalid request origin' });
  const fetchSite = req.get('sec-fetch-site');
  try {
    const parsed = new URL(origin);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== origin) throw new Error('Invalid origin');
    if (fetchSite && fetchSite !== 'same-origin') throw new Error('Cross-origin request');
    if (fetchSite !== 'same-origin' && parsed.host !== req.get('host')) throw new Error('Origin mismatch');
  } catch { return res.status(403).json({ error: 'Invalid request origin' }); }
  next();
}
app.use('/api', sameOrigin);
function requireAdmin(req, res, next) {
  req.admin = session(req);
  if (!req.admin) return res.status(401).json({ error: 'Authentication required' });
  if (req.admin.must_change && req.path !== '/password') return res.status(403).json({ error: 'Change your password before continuing', mustChange: true });
  next();
}
function cookie(res, value, age) { res.setHeader('Set-Cookie', `raiden_session=${value}; HttpOnly; Path=/; SameSite=None; Secure; Partitioned; Max-Age=${age}`); }
app.get('/api/session', (req, res) => res.json({ user: session(req), configured: !!one('SELECT id FROM admins LIMIT 1') }));
app.post('/api/login', loginLimit, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || username.length > 100 || password.length > 200) return res.status(400).json({ error: 'Invalid credentials' });
  const admin = one('SELECT * FROM admins WHERE username=?', username);
  const valid = admin && await bcrypt.compare(password, admin.password_hash);
  if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
  const token = crypto.randomBytes(32).toString('hex');
  run('DELETE FROM sessions WHERE expires<?', now());
  run('INSERT INTO sessions VALUES (?,?,?)', hash(token), admin.id, now() + 8 * 3600000);
  cookie(res, token, 8 * 3600);
  res.json({ user: { id: admin.id, username: admin.username, must_change: admin.must_change } });
});
app.post('/api/logout', (req, res) => { const token = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('raiden_session='))?.slice(15); if (token) run('DELETE FROM sessions WHERE token_hash=?', hash(token)); cookie(res, '', 0); res.json({ ok: true }); });
app.use('/api/admin', requireAdmin);
app.post('/api/admin/password', async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (typeof currentPassword !== 'string' || typeof newPassword !== 'string' || newPassword.length < 12 || newPassword.length > 200) return res.status(400).json({ error: 'Password must be 12–200 characters' });
  const admin = one('SELECT * FROM admins WHERE id=?', req.admin.id);
  if (!await bcrypt.compare(currentPassword, admin.password_hash)) return res.status(400).json({ error: 'Current password is incorrect' });
  run('UPDATE admins SET password_hash=?,must_change=0 WHERE id=?', await bcrypt.hash(newPassword, 12), admin.id);
  run('DELETE FROM sessions WHERE admin_id=?', admin.id); cookie(res, '', 0); res.json({ ok: true });
});

function publicIp(ip) { try { let a = ipaddr.parse(ip); if (a.kind() === 'ipv6' && a.isIPv4MappedAddress()) a = a.toIPv4Address(); return a.range() === 'unicast'; } catch { return false; } }
async function resolvePublic(host, allowPrivate) {
  const clean = host.replace(/^\[|\]$/g, '');
  const addresses = net.isIP(clean) ? [{ address: clean, family: net.isIP(clean) }] : await dns.lookup(clean, { all: true, verbatim: true });
  if (!addresses.length || (!allowPrivate && addresses.some(a => !publicIp(a.address)))) throw new Error('Address is private or unavailable');
  return addresses[0];
}
function tcp(host, port, timeout) { return new Promise(resolve => { const start = now(); const s = net.createConnection({ host, port }); let done = false; const finish = ok => { if (done) return; done = true; s.destroy(); resolve({ ok, latency: ok ? now() - start : null }); }; s.setTimeout(timeout, () => finish(false)); s.on('connect', () => finish(true)); s.on('error', () => finish(false)); }); }
async function httpCheck(s) {
  const url = new URL(s.target); const address = await resolvePublic(url.hostname, s.allow_private);
  return new Promise(resolve => {
    const start = now(); let finished = false; let bytes = 0; let body = '';
    const finish = ok => { if (!finished) { finished = true; resolve({ ok, latency: ok ? now() - start : null }); } };
    const request = (url.protocol === 'https:' ? https : http).request(url, { method: 'GET', timeout: s.timeout, lookup: (_host, _opts, cb) => cb(null, address.address, address.family), headers: { 'User-Agent': 'RaidenStatus/1.0' } }, response => {
      const statusOk = s.expected_status ? response.statusCode === s.expected_status : response.statusCode >= 200 && response.statusCode < 400;
      if (!s.keyword) { response.resume(); return finish(statusOk); }
      response.setEncoding('utf8'); response.on('data', chunk => { bytes += Buffer.byteLength(chunk); body += chunk; if (bytes > 1024 * 1024) { response.destroy(); finish(false); } });
      response.on('end', () => finish(statusOk && body.includes(s.keyword))); response.on('error', () => finish(false));
    });
    request.on('timeout', () => { request.destroy(); finish(false); }); request.on('error', () => finish(false)); request.end();
  });
}
function ping(host, timeout) { return new Promise(resolve => { const start = now(); let output = ''; let child; try { child = spawn('ping', ['-n', '-c', '1', '-W', String(Math.max(1, Math.ceil(timeout / 1000))), host], { stdio: ['ignore', 'pipe', 'pipe'] }); } catch { return resolve({ unavailable: true }); } child.stderr.on('data', d => { output += d.toString().slice(0, 1000); }); child.on('error', () => resolve({ unavailable: true })); child.on('close', code => resolve(code === 0 ? { ok: true, latency: now() - start } : /permission|not permitted/i.test(output) || code === 127 ? { unavailable: true } : { ok: false, latency: null })); }); }
async function check(s) {
  try {
    if (s.type === 'http') return await httpCheck(s);
    if (s.type === 'tcp') return await tcp(s.target, s.port, s.timeout);
    const address = await resolvePublic(s.target, true); const result = await ping(address.address, s.timeout);
    return result.unavailable && s.port ? tcp(address.address, s.port, s.timeout) : result.unavailable ? { ok: false, latency: null } : result;
  } catch { return { ok: false, latency: null }; }
}
const active = new Set();
async function checkService(id) {
  if (active.has(id)) return;
  const s = one('SELECT * FROM services WHERE id=?', id); if (!s || s.paused) return;
  active.add(id);
  try {
    const result = await check(s); const t = now(); const current = one('SELECT * FROM services WHERE id=?', id);
    if (!current || current.paused || current.target !== s.target || current.type !== s.type || current.port !== s.port || current.expected_status !== s.expected_status || current.keyword !== s.keyword || current.allow_private !== s.allow_private || current.timeout !== s.timeout) return;
    const failures = result.ok ? 0 : current.failures + 1;
    const status = result.ok ? 'operational' : failures >= 3 ? 'down' : 'degraded';
    const upSince = result.ok ? (current.status === 'operational' || current.status === 'degraded' ? current.up_since || t : t) : status === 'down' ? null : current.up_since;
    const downSince = status === 'down' ? current.down_since || t : null;
    db.exec('BEGIN');
    try {
      run('UPDATE services SET status=?,failures=?,latency=?,last_check=?,up_since=?,down_since=? WHERE id=?', status, failures, result.latency, t, upSince, downSince, id);
      run('INSERT INTO checks(service_id,checked_at,success,latency) VALUES (?,?,?,?)', id, t, result.ok ? 1 : 0, result.latency);
      run('INSERT INTO daily_checks(service_id,day,total,successful) VALUES (?,?,1,?) ON CONFLICT(service_id,day) DO UPDATE SET total=total+1,successful=successful+excluded.successful', id, new Date(t).toISOString().slice(0,10), result.ok ? 1 : 0);
      if (status === 'down' && current.status !== 'down') run('INSERT INTO incidents(service_id,service_name,started) VALUES (?,?,?)', id, current.name, t);
      if (result.ok && current.status === 'down') run('UPDATE incidents SET resolved=? WHERE service_id=? AND resolved IS NULL', t, id);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
  } catch (e) { console.error('Monitoring error:', e.message); } finally { active.delete(id); }
}
function scheduler() { const t = now(); for (const s of q('SELECT id,last_check,interval_seconds FROM services WHERE paused=0')) if (!s.last_check || t - s.last_check >= s.interval_seconds * 1000) void checkService(s.id); }
setInterval(scheduler, 1000).unref(); scheduler();
function cleanup() { run('DELETE FROM checks WHERE checked_at<?', now()-90*86400000); run('DELETE FROM daily_checks WHERE day<?', new Date(now()-90*86400000).toISOString().slice(0,10)); run('DELETE FROM sessions WHERE expires<?', now()); }
cleanup(); setInterval(cleanup, 86400000).unref();
function validateCategory(b) { if (!b || typeof b.name !== 'string' || !b.name.trim() || b.name.length > 100 || typeof (b.description ?? '') !== 'string' || (b.description || '').length > 500 || !Number.isInteger(Number(b.sort_order || 0))) throw Error('Invalid category'); return [b.name.trim(), (b.description || '').trim(), Number(b.sort_order || 0)]; }
function validateService(b) {
  if (!b || !Number.isInteger(Number(b.category_id)) || !one('SELECT id FROM categories WHERE id=?', Number(b.category_id)) || typeof b.name !== 'string' || !b.name.trim() || b.name.length > 100 || !['http','ping','tcp'].includes(b.type) || typeof b.target !== 'string' || b.target.length > 2048) throw Error('Invalid service');
  const target = b.target.trim();
  if (b.type === 'http') { let u; try { u = new URL(target); } catch { throw Error('Enter a valid HTTP URL'); } if (!['http:','https:'].includes(u.protocol) || u.username || u.password) throw Error('Only HTTP(S) URLs without credentials are allowed'); }
  else if (!/^(?=.{1,253}$)[a-zA-Z0-9][a-zA-Z0-9.:-]*$/.test(target)) throw Error('Enter a valid hostname or IP');
  const port = b.port ? Number(b.port) : null, expected = b.expected_status ? Number(b.expected_status) : null, timeout = Number(b.timeout || 5000), interval = Number(b.interval_seconds || 30), order = Number(b.sort_order || 0);
  if ((b.type === 'tcp' && !port) || (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) || (expected !== null && (!Number.isInteger(expected) || expected < 100 || expected > 599)) || !Number.isInteger(timeout) || timeout < 1000 || timeout > 30000 || !Number.isInteger(interval) || interval < 10 || interval > 86400 || !Number.isInteger(order) || typeof (b.keyword || '') !== 'string' || (b.keyword || '').length > 200) throw Error('Invalid port, timeout, interval, status, or keyword');
  return [Number(b.category_id), b.name.trim(), b.type, target, port, expected, b.keyword || '', timeout, interval, bool(b.allow_private) ? 1 : 0, bool(b.paused) ? 1 : 0, order];
}
function percent(rows) { const total = rows.reduce((a,r)=>a+r.total,0), success = rows.reduce((a,r)=>a+r.successful,0); return total ? Math.round(success / total * 10000) / 100 : null; }
function statusData() {
 const t = now(); const categories = q('SELECT * FROM categories ORDER BY sort_order,id');
 const services = q('SELECT id,category_id,name,type,paused,status,latency,last_check,up_since,down_since,sort_order FROM services ORDER BY sort_order,id');
 const daily = q('SELECT * FROM daily_checks WHERE day>=? ORDER BY day', new Date(t-90*86400000).toISOString().slice(0,10));
 const outages = q('SELECT service_id,started,resolved FROM incidents WHERE service_id IS NOT NULL AND (resolved IS NULL OR resolved>=?)', t-90*86400000);
 const rolling = new Map();
 for (const days of [1,7,30,90]) for (const row of q('SELECT service_id, COUNT(*) AS total, SUM(success) AS successful FROM checks WHERE checked_at>=? GROUP BY service_id', t-days*86400000)) { if (!rolling.has(row.service_id)) rolling.set(row.service_id, {}); rolling.get(row.service_id)[days] = percent([row]); }
 for (const s of services) {
   s.uptime = rolling.get(s.id) || {};
   s.history = Array.from({length:90}, (_,i) => { const day = new Date(Date.UTC(new Date(t).getUTCFullYear(),new Date(t).getUTCMonth(),new Date(t).getUTCDate()-89+i)).toISOString().slice(0,10); const d = daily.find(x=>x.service_id===s.id && x.day===day); const start=Date.parse(day+'T00:00:00Z'), end=Math.min(start+86400000,t); const downtimeMs=outages.filter(o=>o.service_id===s.id).reduce((sum,o)=>sum+Math.max(0,Math.min(o.resolved || t,end)-Math.max(o.started,start)),0); return { day, uptime: d ? percent([d]) : null, failed: d ? d.total-d.successful : 0, total: d?.total || 0, downtimeMinutes: Math.ceil(downtimeMs/60000) }; });
 }
 for (const c of categories) { c.services = services.filter(s=>s.category_id===c.id); const valid = c.services.filter(s=>!s.paused); c.status = valid.some(s=>s.status==='down') ? 'down' : valid.some(s=>s.status==='degraded') ? 'degraded' : valid.length && valid.every(s=>s.status==='operational') ? 'operational' : 'unknown'; c.uptime = percent(daily.filter(d=>valid.some(s=>s.id===d.service_id))); }
 const valid = services.filter(s=>!s.paused); const down = valid.filter(s=>s.status==='down').length;
 const overall = down && down === valid.length ? 'major' : down || valid.some(s=>s.status==='degraded') ? 'partial' : valid.length && valid.every(s=>s.status==='operational') ? 'operational' : 'unknown';
 return { overall, categories, incidents: q('SELECT * FROM incidents WHERE started>=? OR resolved IS NULL ORDER BY started DESC LIMIT 50', t-90*86400000), notices: q('SELECT * FROM notices ORDER BY created DESC LIMIT 20'), checkedAt: t };
}
app.get('/api/status', (_req,res) => res.json(statusData()));
app.get('/api/admin/services', (_req,res) => res.json(q('SELECT * FROM services ORDER BY sort_order,id')));
app.post('/api/admin/categories', (req,res,next)=> { try { const v=validateCategory(req.body); const r=run('INSERT INTO categories(name,description,sort_order) VALUES (?,?,?)',...v); res.json({id:Number(r.lastInsertRowid)}); } catch(e){next(e);} });
app.put('/api/admin/categories/:id', (req,res,next)=> { try { const v=validateCategory(req.body); run('UPDATE categories SET name=?,description=?,sort_order=? WHERE id=?',...v,Number(req.params.id)); res.json({ok:true}); } catch(e){next(e);} });
app.delete('/api/admin/categories/:id', (req,res)=> { const id=Number(req.params.id); run('UPDATE incidents SET resolved=? WHERE resolved IS NULL AND service_id IN (SELECT id FROM services WHERE category_id=?)',now(),id); run('DELETE FROM categories WHERE id=?',id); res.json({ok:true}); });
app.post('/api/admin/services', (req,res,next)=> { try { const v=validateService(req.body); const r=run('INSERT INTO services(category_id,name,type,target,port,expected_status,keyword,timeout,interval_seconds,allow_private,paused,sort_order) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',...v); const id=Number(r.lastInsertRowid); void checkService(id); res.json({id}); } catch(e){next(e);} });
app.put('/api/admin/services/:id', (req,res,next)=> { try { const v=validateService(req.body); const id=Number(req.params.id); const old=one('SELECT * FROM services WHERE id=?',id); if(!old) return res.status(404).json({error:'Service not found'}); run('UPDATE services SET category_id=?,name=?,type=?,target=?,port=?,expected_status=?,keyword=?,timeout=?,interval_seconds=?,allow_private=?,paused=?,sort_order=? WHERE id=?',...v,id); if (old.target!==v[3] || old.type!==v[2] || old.port!==v[4] || old.paused !== v[10] || old.expected_status !== v[5] || old.keyword !== v[6] || old.allow_private !== v[9]) { run("UPDATE services SET status='unknown',failures=0,last_check=NULL,up_since=NULL,down_since=NULL WHERE id=?",id); run('UPDATE incidents SET resolved=? WHERE service_id=? AND resolved IS NULL',now(),id); } void checkService(id); res.json({ok:true}); } catch(e){next(e);} });
app.delete('/api/admin/services/:id', (req,res)=> { const id=Number(req.params.id); run('UPDATE incidents SET resolved=? WHERE service_id=? AND resolved IS NULL',now(),id); run('DELETE FROM services WHERE id=?',id); res.json({ok:true}); });
app.post('/api/admin/services/:id/check', async(req,res)=> { const s=one('SELECT * FROM services WHERE id=?',Number(req.params.id)); if(!s || s.paused) return res.status(400).json({error:'Service is missing or paused'}); await checkService(s.id); res.json({ok:true}); });
app.delete('/api/admin/incidents/:id', (req,res)=> { const incident=one('SELECT * FROM incidents WHERE id=?',Number(req.params.id)); if(incident && !incident.resolved) return res.status(400).json({error:'Active incidents cannot be deleted'}); run('DELETE FROM incidents WHERE id=?',Number(req.params.id)); res.json({ok:true}); });
app.post('/api/admin/notices', (req,res)=> { const {title,body}=req.body || {}; if(typeof title!=='string'||!title.trim()||title.length>120||typeof body!=='string'||!body.trim()||body.length>2000) return res.status(400).json({error:'Invalid notice'}); run('INSERT INTO notices(title,body,created) VALUES (?,?,?)',title.trim(),body.trim(),now()); res.json({ok:true}); });
app.delete('/api/admin/notices/:id', (req,res)=> {run('DELETE FROM notices WHERE id=?',Number(req.params.id)); res.json({ok:true});});
app.use('/api', (_req,res)=>res.status(404).json({error:'Not found'}));
app.use(express.static(path.join(__dirname,'public')));
app.get('/', (_req,res)=>res.sendFile(path.join(__dirname,'public','status.html')));
app.use((err,req,res,next)=> { console.error(err.message); res.status(400).json({error: err.message || 'Invalid request'}); });
const port = Number(process.env.PORT || 3001);
app.listen(port, '0.0.0.0', ()=>console.log(`Raiden Status listening on ${port}`));
