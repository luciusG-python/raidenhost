const { createHash, randomBytes } = require('node:crypto');
const bcrypt = require('bcryptjs');
const { and, eq, gt } = require('drizzle-orm');
const { admins, sessions, loginAttempts } = require('./raiden-schema.cjs');

const hash = value => createHash('sha256').update(value).digest('hex');
const DUMMY_HASH = '$2a$12$C6UzMDM.H6dfI/f/IKcEe.5TzJQoIhHp/4xLTuivJoCwiq43AtW7W';
const SESSION_SECONDS = 8 * 60 * 60;

function tokenFrom(request) {
  const value = (request.headers.get('cookie') || '').split(';').map(item => item.trim()).find(item => item.startsWith('raiden_session='))?.slice('raiden_session='.length);
  return value && /^[a-f0-9]{64}$/.test(value) ? value : null;
}
function cookie(value, seconds) {
  return `raiden_session=${value}; HttpOnly; Path=/; SameSite=None; Secure; Partitioned; Max-Age=${seconds}`;
}
async function getSession(db, request, lock = false) {
  const token = tokenFrom(request);
  if (!token) return null;
  let query = db.select({ id: admins.id, username: admins.username, must_change: admins.must_change })
    .from(sessions).innerJoin(admins, eq(admins.id, sessions.admin_id))
    .where(and(eq(sessions.token_hash, hash(token)), gt(sessions.expires, Date.now())));
  if (lock) query = query.for('update');
  const [user] = await query;
  return user || null;
}
async function countAttempt(tx, key, now, maximum) {
  await tx.insert(loginAttempts).values({ key, attempts: 0, window_start: now }).onConflictDoNothing();
  const [entry] = await tx.select().from(loginAttempts).where(eq(loginAttempts.key, key)).for('update');
  const reset = now - entry.window_start >= 15 * 60000;
  const attempts = reset ? 0 : entry.attempts;
  if (attempts >= maximum) return false;
  await tx.update(loginAttempts).set({ attempts: attempts + 1, window_start: reset ? now : entry.window_start }).where(eq(loginAttempts.key, key));
  return true;
}
async function login(db, username, password) {
  return db.transaction(async tx => {
    const now = Date.now();
    if (!await countAttempt(tx, 'global', now, 30)) return { error: 'Too many attempts. Try again later.', status: 429 };
    const accountKey = `account:${hash(username)}`;
    if (!await countAttempt(tx, accountKey, now, 10)) return { error: 'Too many attempts. Try again later.', status: 429 };
    const [admin] = await tx.select().from(admins).where(eq(admins.username, username)).for('update');
    const valid = await bcrypt.compare(password, admin?.password_hash || DUMMY_HASH);
    if (!admin || !valid) return { error: 'Invalid credentials', status: 401 };
    await tx.delete(loginAttempts).where(eq(loginAttempts.key, accountKey));
    const token = randomBytes(32).toString('hex');
    await tx.insert(sessions).values({ token_hash: hash(token), admin_id: admin.id, expires: now + SESSION_SECONDS * 1000 });
    return { user: { id: admin.id, username: admin.username, must_change: admin.must_change }, cookie: cookie(token, SESSION_SECONDS) };
  });
}
module.exports = { hash, tokenFrom, cookie, getSession, login };
