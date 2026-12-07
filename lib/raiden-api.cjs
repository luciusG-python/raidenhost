const bcrypt = require('bcryptjs');
const { and, asc, eq, isNull } = require('drizzle-orm');
const { admins, sessions, categories, services, incidents, notices } = require('./raiden-schema.cjs');
const { readStatus } = require('./raiden-status.cjs');
const { tokenFrom, hash, cookie, getSession, login } = require('./raiden-auth.cjs');
const validate = require('./raiden-validation.cjs');

function json(value, status = 200, headers = {}) {
  return Response.json(value, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
}
function error(message, status) { return json({ error: message }, status); }
function sameOrigin(request) {
  const origin = request.headers.get('origin');
  const host = request.headers.get('host');
  const site = request.headers.get('sec-fetch-site');
  if (!origin || !host || request.headers.get('x-requested-with') !== 'RaidenStatus' || (site && site !== 'same-origin')) return false;
  try { const url = new URL(origin); return ['http:', 'https:'].includes(url.protocol) && url.origin === origin && url.host.toLowerCase() === host.toLowerCase(); } catch { return false; }
}
async function bodyOf(request) {
  if (!(request.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) validate.fail('Expected JSON');
  const length = request.headers.get('content-length');
  if (length && (!/^\d+$/.test(length) || Number(length) > 16384)) validate.fail('Request too large');
  const reader = request.body?.getReader();
  if (!reader) validate.fail('Expected JSON');
  const chunks = []; let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 16384) { await reader.cancel(); validate.fail('Request too large'); }
    chunks.push(value);
  }
  try { return JSON.parse(Buffer.concat(chunks.map(chunk => Buffer.from(chunk))).toString('utf8')); } catch { validate.fail('Invalid JSON'); }
}
function routeId(value) {
  if (!/^[1-9]\d{0,9}$/.test(value || '') || Number(value) > 2147483647) validate.fail('Invalid identifier');
  return Number(value);
}
async function authorized(tx, request, passwordOnly = false) {
  const user = await getSession(tx, request, true);
  if (!user) { const e = new Error('Authentication required'); e.status = 401; throw e; }
  if (user.must_change && !passwordOnly) { const e = new Error('Change your password before continuing'); e.status = 403; e.mustChange = true; throw e; }
  return user;
}
async function adminMutation(db, request, parts, method) {
  return db.transaction(async tx => {
    const isPassword = parts.length === 2 && parts[1] === 'password' && method === 'POST';
    const admin = await authorized(tx, request, isPassword);
    if (isPassword) {
      const body = await bodyOf(request); validate.fields(body, ['currentPassword', 'newPassword']);
      if (typeof body.currentPassword !== 'string' || body.currentPassword.length > 200 || typeof body.newPassword !== 'string' || body.newPassword.length < 12 || Buffer.byteLength(body.newPassword) > 72) validate.fail('Password must be at least 12 characters and at most 72 UTF-8 bytes');
      const [row] = await tx.select().from(admins).where(eq(admins.id, admin.id)).for('update');
      if (!row || !await bcrypt.compare(body.currentPassword, row.password_hash)) validate.fail('Current password is incorrect');
      await tx.update(admins).set({ password_hash: await bcrypt.hash(body.newPassword, 12), must_change: 0 }).where(eq(admins.id, admin.id));
      await tx.delete(sessions).where(eq(sessions.admin_id, admin.id));
      return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
    }
    const resource = parts[1];
    if (resource === 'categories' && parts.length === 2 && method === 'POST') {
      const [row] = await tx.insert(categories).values(validate.category(await bodyOf(request))).returning({ id: categories.id });
      return json({ id: row.id });
    }
    if (resource === 'categories' && parts.length === 3 && method === 'PUT') {
      const rows = await tx.update(categories).set(validate.category(await bodyOf(request))).where(eq(categories.id, routeId(parts[2]))).returning({ id: categories.id });
      return rows.length ? json({ ok: true }) : error('Category not found', 404);
    }
    if (resource === 'categories' && parts.length === 3 && method === 'DELETE') {
      const id = routeId(parts[2]);
      const [category] = await tx.select({ id: categories.id }).from(categories).where(eq(categories.id, id)).for('update');
      if (!category) return error('Category not found', 404);
      const members = await tx.select({ id: services.id }).from(services).where(eq(services.category_id, id)).for('update');
      for (const member of members) await tx.update(incidents).set({ resolved: Date.now() }).where(and(eq(incidents.service_id, member.id), isNull(incidents.resolved)));
      const rows = await tx.delete(categories).where(eq(categories.id, id)).returning({ id: categories.id });
      return rows.length ? json({ ok: true }) : error('Category not found', 404);
    }
    if (resource === 'services' && parts.length === 2 && method === 'POST') {
      const values = validate.service(await bodyOf(request));
      const [category] = await tx.select({ id: categories.id }).from(categories).where(eq(categories.id, values.category_id));
      if (!category) validate.fail('Category not found');
      const [row] = await tx.insert(services).values({ ...values, status: 'unknown', failures: 0 }).returning({ id: services.id });
      return json({ id: row.id });
    }
    if (resource === 'services' && parts.length === 3 && method === 'PUT') {
      const id = routeId(parts[2]); const values = validate.service(await bodyOf(request));
      const [category] = await tx.select({ id: categories.id }).from(categories).where(eq(categories.id, values.category_id));
      if (!category) validate.fail('Category not found');
      const [old] = await tx.select().from(services).where(eq(services.id, id)).for('update');
      if (!old) return error('Service not found', 404);
      const changed = ['target', 'type', 'port', 'expected_status', 'keyword', 'allow_private', 'timeout', 'paused'].some(key => old[key] !== values[key]);
      const reset = changed ? { status: 'unknown', failures: 0, latency: null, last_check: null, up_since: null, down_since: null, lease_token: null, lease_until: null } : {};
      await tx.update(services).set({ ...values, ...reset }).where(eq(services.id, id));
      if (changed) await tx.update(incidents).set({ resolved: Date.now() }).where(and(eq(incidents.service_id, id), isNull(incidents.resolved)));
      return json({ ok: true });
    }
    if (resource === 'services' && parts.length === 3 && method === 'DELETE') {
      const id = routeId(parts[2]);
      const [old] = await tx.select({ id: services.id }).from(services).where(eq(services.id, id)).for('update');
      if (!old) return error('Service not found', 404);
      await tx.update(incidents).set({ resolved: Date.now() }).where(and(eq(incidents.service_id, id), isNull(incidents.resolved)));
      await tx.delete(services).where(eq(services.id, id));
      return json({ ok: true });
    }
    if (resource === 'services' && parts.length === 4 && parts[3] === 'check' && method === 'POST') {
      const id = routeId(parts[2]);
      const [service] = await tx.select().from(services).where(eq(services.id, id)).for('update');
      if (!service || service.paused) validate.fail('Service is missing or paused');
      if (service.lease_until && service.lease_until > Date.now()) return error('A check is already running', 409);
      await tx.update(services).set({ last_check: null }).where(eq(services.id, id));
      return json({ ok: true, queued: true });
    }
    if (resource === 'incidents' && parts.length === 3 && method === 'DELETE') {
      const id = routeId(parts[2]);
      const [row] = await tx.select().from(incidents).where(eq(incidents.id, id)).for('update');
      if (!row) return error('Incident not found', 404);
      if (!row.resolved) validate.fail('Active incidents cannot be deleted');
      await tx.delete(incidents).where(eq(incidents.id, id)); return json({ ok: true });
    }
    if (resource === 'notices' && parts.length === 2 && method === 'POST') {
      await tx.insert(notices).values({ ...validate.notice(await bodyOf(request)), created: Date.now() }); return json({ ok: true });
    }
    if (resource === 'notices' && parts.length === 3 && method === 'DELETE') {
      const rows = await tx.delete(notices).where(eq(notices.id, routeId(parts[2]))).returning({ id: notices.id });
      return rows.length ? json({ ok: true }) : error('Notice not found', 404);
    }
    return error('Not found', 404);
  });
}
async function dispatch(request, db) {
  const parts = new URL(request.url).pathname.split('/').filter(Boolean).slice(1);
  const method = request.method;
  if (!['GET', 'POST', 'PUT', 'DELETE'].includes(method)) return error('Method not allowed', 405);
  if (method !== 'GET' && !sameOrigin(request)) return error('Invalid request origin', 403);
  try {
    if (parts.length === 1 && parts[0] === 'status' && method === 'GET') return json(await readStatus(db));
    if (parts.length === 1 && parts[0] === 'session' && method === 'GET') {
      const [user, existing] = await Promise.all([getSession(db, request), db.select({ id: admins.id }).from(admins).limit(1)]);
      return json({ user, configured: existing.length > 0 });
    }
    if (parts.length === 1 && parts[0] === 'login' && method === 'POST') {
      const body = await bodyOf(request); validate.fields(body, ['username', 'password']);
      if (typeof body.username !== 'string' || !body.username || body.username.length > 100 || typeof body.password !== 'string' || !body.password || body.password.length > 200) validate.fail('Invalid credentials');
      const result = await login(db, body.username, body.password);
      return result.error ? error(result.error, result.status) : json({ user: result.user }, 200, { 'Set-Cookie': result.cookie });
    }
    if (parts.length === 1 && parts[0] === 'logout' && method === 'POST') {
      const token = tokenFrom(request); if (token) await db.delete(sessions).where(eq(sessions.token_hash, hash(token)));
      return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
    }
    if (parts[0] === 'admin' && method === 'GET') {
      const user = await getSession(db, request);
      if (!user) return error('Authentication required', 401);
      if (user.must_change) return json({ error: 'Change your password before continuing', mustChange: true }, 403);
      if (parts.length === 2 && parts[1] === 'services') return json(await db.select().from(services).orderBy(asc(services.sort_order), asc(services.id)));
      return error('Not found', 404);
    }
    if (parts[0] === 'admin' && method !== 'GET') return await adminMutation(db, request, parts, method);
    return error('Not found', 404);
  } catch (e) {
    if (e.status) return json({ error: e.message, ...(e.mustChange ? { mustChange: true } : {}) }, e.status);
    console.error('Raiden API request failed');
    return error('The status service is temporarily unavailable', 503);
  }
}
async function handle(request) {
  try { return await dispatch(request, require('./raiden-db.cjs').db); }
  catch { return error('The status service is temporarily unavailable', 503); }
}
module.exports = { handle, dispatch, sameOrigin };
