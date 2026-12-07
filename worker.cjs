require('dotenv').config({ path: ['.env.development.local', '.env'], quiet: true });
const { randomUUID } = require('node:crypto');
const { and, eq, isNull, lt, or } = require('drizzle-orm');
const schema = require('./lib/raiden-schema.cjs');
const { check, transition, isDue } = require('./lib/raiden-checks.cjs');
const { services, checks, dailyChecks, incidents, sessions, loginAttempts } = schema;

function createWorker(db, pool, checker = check) {
const active = new Set();
const MAX_CONCURRENT = 10;
const LEASE_MS = 120000;
const configFields = ['target', 'type', 'port', 'expected_status', 'keyword', 'allow_private', 'timeout'];
let stopping = false;
let polling = false;

async function runService(candidate) {
  const token = randomUUID();
  const timestamp = Date.now();
  const lastCheckCondition = candidate.last_check === null ? isNull(services.last_check) : eq(services.last_check, candidate.last_check);
  const claimed = await db.update(services).set({ lease_token: token, lease_until: timestamp + LEASE_MS }).where(and(
    eq(services.id, candidate.id), eq(services.paused, 0), lastCheckCondition,
    or(isNull(services.lease_until), lt(services.lease_until, timestamp)),
  )).returning();
  if (!claimed.length) return;
  const observed = claimed[0];
  try {
    const result = await checker(observed);
    await db.transaction(async tx => {
      const [current] = await tx.select().from(services).where(eq(services.id, observed.id)).for('update');
      if (!current || current.lease_token !== token) return;
      const now = Date.now();
      if (current.paused || current.lease_until <= now || configFields.some(field => current[field] !== observed[field])) {
        await tx.update(services).set({ lease_token: null, lease_until: null }).where(eq(services.id, observed.id));
        return;
      }
      const next = transition(current, result, now);
      await tx.update(services).set({ ...next, lease_token: null, lease_until: null }).where(eq(services.id, current.id));
      await tx.insert(checks).values({ service_id: current.id, checked_at: now, success: result.ok ? 1 : 0, latency: result.latency });
      const day = new Date(now).toISOString().slice(0, 10);
      await tx.insert(dailyChecks).values({ service_id: current.id, day, total: 0, successful: 0 }).onConflictDoNothing();
      const [daily] = await tx.select().from(dailyChecks).where(and(eq(dailyChecks.service_id, current.id), eq(dailyChecks.day, day))).for('update');
      await tx.update(dailyChecks).set({ total: daily.total + 1, successful: daily.successful + (result.ok ? 1 : 0) }).where(and(eq(dailyChecks.service_id, current.id), eq(dailyChecks.day, day)));
      if (next.status === 'down' && current.status !== 'down') await tx.insert(incidents).values({ service_id: current.id, service_name: current.name, started: now });
      if (result.ok && current.status === 'down') await tx.update(incidents).set({ resolved: now }).where(and(eq(incidents.service_id, current.id), isNull(incidents.resolved)));
    });
  } catch {
    console.error('A monitoring check could not be saved; its lease will expire.');
  }
}
async function poll() {
  if (polling || stopping) return;
  polling = true;
  try {
    const timestamp = Date.now();
    const candidates = await db.select().from(services).where(eq(services.paused, 0));
    for (const candidate of candidates) {
      if (active.size >= MAX_CONCURRENT) break;
      if (active.has(candidate.id) || !isDue(candidate, timestamp)) continue;
      active.add(candidate.id);
      void runService(candidate).catch(() => console.error('A monitor could not be claimed.')).finally(() => active.delete(candidate.id));
    }
  } catch { console.error('Monitor polling failed; will retry.'); }
  finally { polling = false; }
}
async function cleanup() {
  const now = Date.now();
  try {
    await db.delete(checks).where(lt(checks.checked_at, now - 90 * 86400000));
    await db.delete(dailyChecks).where(lt(dailyChecks.day, new Date(now - 90 * 86400000).toISOString().slice(0, 10)));
    await db.delete(sessions).where(lt(sessions.expires, now));
    await db.delete(loginAttempts).where(lt(loginAttempts.window_start, now - 86400000));
  } catch { console.error('Monitor retention cleanup failed; will retry.'); }
}
let timer, cleanupTimer;
function start() {
  if (timer) return;
  timer = setInterval(poll, 1000);
  cleanupTimer = setInterval(cleanup, 86400000);
  void cleanup();
  void poll();
}
async function shutdown() {
  stopping = true;
  clearInterval(timer);
  clearInterval(cleanupTimer);
  while (active.size || polling) await new Promise(resolve => setTimeout(resolve, 100));
  if (pool) await pool.end();
}
return { runService, poll, start, shutdown };
}
module.exports = { createWorker };
if (require.main === module) {
  const { db, pool } = require('./lib/raiden-db.cjs');
  const worker = createWorker(db, pool);
  process.once('SIGTERM', () => void worker.shutdown());
  process.once('SIGINT', () => void worker.shutdown());
  console.log('Raiden monitoring worker started.');
  worker.start();
}
