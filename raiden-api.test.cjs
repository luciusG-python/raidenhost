const test = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcryptjs');

const ddl = [
  'CREATE TABLE raiden_admins (id serial PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL, must_change integer NOT NULL)',
  'CREATE TABLE raiden_categories (id serial PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT \'\', sort_order integer NOT NULL DEFAULT 0)',
  "CREATE TABLE raiden_services (id serial PRIMARY KEY, category_id integer NOT NULL REFERENCES raiden_categories(id) ON DELETE CASCADE, name text NOT NULL, type text NOT NULL, target text NOT NULL, port integer, expected_status integer, keyword text NOT NULL DEFAULT '', timeout integer NOT NULL DEFAULT 5000, interval_seconds integer NOT NULL DEFAULT 30, allow_private integer NOT NULL DEFAULT 0, paused integer NOT NULL DEFAULT 0, sort_order integer NOT NULL DEFAULT 0, status text NOT NULL DEFAULT 'unknown', failures integer NOT NULL DEFAULT 0, latency integer, last_check bigint, up_since bigint, down_since bigint, lease_token text, lease_until bigint)",
  'CREATE TABLE raiden_checks (id serial PRIMARY KEY, service_id integer NOT NULL REFERENCES raiden_services(id) ON DELETE CASCADE, checked_at bigint NOT NULL, success integer NOT NULL, latency integer)',
  'CREATE TABLE raiden_daily_checks (service_id integer NOT NULL REFERENCES raiden_services(id) ON DELETE CASCADE, day text NOT NULL, total integer NOT NULL, successful integer NOT NULL, PRIMARY KEY (service_id, day))',
  'CREATE TABLE raiden_incidents (id serial PRIMARY KEY, service_id integer REFERENCES raiden_services(id) ON DELETE SET NULL, service_name text NOT NULL, started bigint NOT NULL, resolved bigint)',
  'CREATE TABLE raiden_notices (id serial PRIMARY KEY, title text NOT NULL, body text NOT NULL, created bigint NOT NULL)',
  'CREATE TABLE raiden_sessions (token_hash text PRIMARY KEY, admin_id integer NOT NULL, expires bigint NOT NULL)',
  'CREATE TABLE raiden_login_attempts (key text PRIMARY KEY, attempts integer NOT NULL DEFAULT 0, window_start bigint NOT NULL)',
];

async function setup() {
  const { PGlite } = await import('@electric-sql/pglite');
  const { drizzle } = await import('drizzle-orm/pglite');
  const client = new PGlite();
  for (const statement of ddl) await client.exec(statement);
  const db = drizzle(client);
  await client.query('INSERT INTO raiden_admins(username,password_hash,must_change) VALUES ($1,$2,0)', ['admin', await bcrypt.hash('correct-horse-battery', 4)]);
  return db;
}
const { dispatch } = require('./lib/raiden-api.cjs');
const base = 'https://status.example';
function req(path, { method = 'GET', body, cookie, origin = base } = {}) {
  const headers = { host: 'status.example' };
  if (cookie) headers.cookie = cookie;
  if (method !== 'GET') Object.assign(headers, { origin, 'x-requested-with': 'RaidenStatus', 'content-type': 'application/json' });
  return new Request(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}
async function signIn(db) {
  const res = await dispatch(req('/api/login', { method: 'POST', body: { username: 'admin', password: 'correct-horse-battery' } }), db);
  assert.equal(res.status, 200);
  return res.headers.get('set-cookie').split(';')[0];
}

test('rejects unauthenticated and cross-origin mutations', async () => {
  const db = await setup();
  assert.equal((await dispatch(req('/api/admin/categories', { method: 'POST', body: { name: 'x' } }), db)).status, 401);
  assert.equal((await dispatch(req('/api/admin/categories', { method: 'POST', body: { name: 'x' }, origin: 'https://evil.example' }), db)).status, 403);
  assert.equal((await dispatch(req('/api/login', { method: 'POST', body: { username: 'admin', password: 'wrong' } }), db)).status, 401);
});

test('admin manages categories, services, notices and queues checks', async () => {
  const db = await setup();
  const cookie = await signIn(db);
  const category = await (await dispatch(req('/api/admin/categories', { method: 'POST', cookie, body: { name: 'Core', description: '' } }), db)).json();
  const bad = await dispatch(req('/api/admin/services', { method: 'POST', cookie, body: { category_id: category.id, name: 'Bad', type: 'http', target: 'ftp://x' } }), db);
  assert.equal(bad.status, 400);
  const service = await (await dispatch(req('/api/admin/services', { method: 'POST', cookie, body: { category_id: category.id, name: 'Site', type: 'http', target: 'https://example.com', keyword: ' healthy ' } }), db)).json();
  assert.ok(service.id);
  assert.equal((await dispatch(req(`/api/admin/services/${service.id}/check`, { method: 'POST', cookie }), db)).status, 200);
  const list = await (await dispatch(req('/api/admin/services', { cookie }), db)).json();
  assert.equal(list.length, 1);
  assert.equal(list[0].keyword, ' healthy ');
  assert.equal((await dispatch(req('/api/admin/notices', { method: 'POST', cookie, body: { title: 'Hi', body: 'There' } }), db)).status, 200);
  const status = await dispatch(req('/api/status'), db);
  assert.equal(status.status, 200);
  assert.equal(JSON.stringify(await status.json()).includes('https://example.com'), false);
  const schema = require('./lib/raiden-schema.cjs');
  await db.insert(schema.incidents).values({ service_id: service.id, service_name: 'Site', started: Date.now() });
  assert.equal((await dispatch(req(`/api/admin/categories/${category.id}`, { method: 'DELETE', cookie }), db)).status, 200);
  const [incident] = await db.select().from(schema.incidents);
  assert.equal(incident.service_id, null);
  assert.ok(incident.resolved);
  assert.deepEqual(await (await dispatch(req('/api/admin/services', { cookie }), db)).json(), []);
});

test('worker leases avoid duplicate checks across workers', async () => {
  const db = await setup();
  const schema = require('./lib/raiden-schema.cjs');
  const { createWorker } = require('./worker.cjs');
  const { eq } = require('drizzle-orm');
  const [category] = await db.insert(schema.categories).values({ name: 'Core', description: '', sort_order: 0 }).returning();
  const [service] = await db.insert(schema.services).values({ category_id: category.id, name: 'Site', type: 'http', target: 'https://example.com', keyword: '', timeout: 1000, interval_seconds: 30, allow_private: 0, paused: 0, sort_order: 0, status: 'unknown', failures: 0 }).returning();
  let startCheck, finishCheck, calls = 0;
  const started = new Promise(resolve => { startCheck = resolve; });
  const pending = new Promise(resolve => { finishCheck = resolve; });
  const checker = async () => { calls++; startCheck(); await pending; return { ok: true, latency: 12 }; };
  const first = createWorker(db, null, checker);
  const second = createWorker(db, null, checker);
  const firstRun = first.runService(service);
  await started;
  await second.runService(service);
  assert.equal(calls, 1);
  finishCheck();
  await firstRun;
  const records = await db.select().from(schema.checks).where(eq(schema.checks.service_id, service.id));
  const [updated] = await db.select().from(schema.services).where(eq(schema.services.id, service.id));
  assert.equal(records.length, 1);
  assert.equal(updated.status, 'operational');
  const failedWorker = createWorker(db, null, async () => ({ ok: false, latency: null }));
  for (let i = 0; i < 3; i++) {
    const [current] = await db.select().from(schema.services).where(eq(schema.services.id, service.id));
    await failedWorker.runService(current);
  }
  const [down] = await db.select().from(schema.services).where(eq(schema.services.id, service.id));
  const [outage] = await db.select().from(schema.incidents).where(eq(schema.incidents.service_id, service.id));
  assert.equal(down.status, 'down');
  assert.equal(outage.resolved, null);
  const recoveredWorker = createWorker(db, null, async () => ({ ok: true, latency: 8 }));
  await recoveredWorker.runService(down);
  const [recovered] = await db.select().from(schema.incidents).where(eq(schema.incidents.id, outage.id));
  assert.ok(recovered.resolved);
  let signalStarted, finishStale;
  const staleStarted = new Promise(resolve => { signalStarted = resolve; });
  const stalePending = new Promise(resolve => { finishStale = resolve; });
  const staleWorker = createWorker(db, null, async () => { signalStarted(); await stalePending; return { ok: true, latency: 10 }; });
  const [current] = await db.select().from(schema.services).where(eq(schema.services.id, service.id));
  const staleRun = staleWorker.runService(current);
  await staleStarted;
  await db.update(schema.services).set({ target: 'https://changed.example' }).where(eq(schema.services.id, service.id));
  finishStale();
  await staleRun;
  const afterChange = await db.select().from(schema.checks).where(eq(schema.checks.service_id, service.id));
  assert.equal(afterChange.length, 5);
});

test('initial passwords cannot access the admin dashboard until changed', async () => {
  const db = await setup();
  const { admins } = require('./lib/raiden-schema.cjs');
  await db.update(admins).set({ must_change: 1 });
  const cookie = await signIn(db);
  const blocked = await dispatch(req('/api/admin/services', { cookie }), db);
  assert.equal(blocked.status, 403);
  assert.equal((await blocked.json()).mustChange, true);
  const changed = await dispatch(req('/api/admin/password', { method: 'POST', cookie, body: { currentPassword: 'correct-horse-battery', newPassword: 'a-much-longer-password' } }), db);
  assert.equal(changed.status, 200);
  const fresh = await dispatch(req('/api/login', { method: 'POST', body: { username: 'admin', password: 'a-much-longer-password' } }), db);
  assert.equal(fresh.status, 200);
});

test('password change invalidates the session', async () => {
  const db = await setup();
  const cookie = await signIn(db);
  const res = await dispatch(req('/api/admin/password', { method: 'POST', cookie, body: { currentPassword: 'correct-horse-battery', newPassword: 'a-much-longer-password' } }), db);
  assert.equal(res.status, 200);
  assert.equal((await dispatch(req('/api/admin/services', { cookie }), db)).status, 401);
});
