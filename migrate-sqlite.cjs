require('dotenv').config({ path: ['.env.development.local', '.env'] });
const { DatabaseSync, backup } = require('node:sqlite');
const { mkdtemp, rm } = require('node:fs/promises');
const { existsSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { Pool } = require('pg');
const { drizzle } = require('drizzle-orm/node-postgres');
const { count } = require('drizzle-orm');
const schema = require('./lib/raiden-schema.cjs');

async function main() {
  const sourcePath = resolve(process.env.DATABASE_PATH || './data/raiden.sqlite');
  if (!existsSync(sourcePath)) throw new Error('Source SQLite database does not exist.');
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required.');
  const tempDir = await mkdtemp(join(tmpdir(), 'raiden-migration-'));
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  let source;
  let snapshot;
  try {
    source = new DatabaseSync(sourcePath, { readOnly: true });
    const snapshotPath = join(tempDir, 'snapshot.sqlite');
    await backup(source, snapshotPath);
    snapshot = new DatabaseSync(snapshotPath, { readOnly: true });
    const read = name => snapshot.prepare(`SELECT * FROM ${name}`).all();
    const rows = {
      admins: read('admins'), categories: read('categories'), services: read('services'),
      checks: read('checks'), dailyChecks: read('daily_checks'), incidents: read('incidents'), notices: read('notices'),
    };
    const db = drizzle(pool, { schema });
    await db.transaction(async tx => {
      for (const [name, table] of Object.entries(schema)) {
        const [{ value }] = await tx.select({ value: count() }).from(table);
        if (value !== 0) throw new Error(`Destination table ${name} is not empty; migration stopped without changes.`);
      }
      const categoryIds = new Map();
      const serviceIds = new Map();
      for (const { id, ...values } of rows.admins) await tx.insert(schema.admins).values(values);
      for (const { id, ...values } of rows.categories) {
        const [created] = await tx.insert(schema.categories).values(values).returning({ id: schema.categories.id });
        categoryIds.set(id, created.id);
      }
      for (const { id, ...values } of rows.services) {
        if (!categoryIds.has(values.category_id)) throw new Error('A service references a missing category.');
        const [created] = await tx.insert(schema.services).values({ ...values, category_id: categoryIds.get(values.category_id) }).returning({ id: schema.services.id });
        serviceIds.set(id, created.id);
      }
      for (const { id, ...values } of rows.checks) {
        if (!serviceIds.has(values.service_id)) throw new Error('A check references a missing service.');
        await tx.insert(schema.checks).values({ ...values, service_id: serviceIds.get(values.service_id) });
      }
      for (const values of rows.dailyChecks) {
        if (!serviceIds.has(values.service_id)) throw new Error('Daily history references a missing service.');
        await tx.insert(schema.dailyChecks).values({ ...values, service_id: serviceIds.get(values.service_id) });
      }
      for (const { id, ...values } of rows.incidents) {
        if (values.service_id !== null && !serviceIds.has(values.service_id)) throw new Error('An incident references a missing service.');
        await tx.insert(schema.incidents).values({ ...values, service_id: values.service_id === null ? null : serviceIds.get(values.service_id) });
      }
      for (const { id, ...values } of rows.notices) await tx.insert(schema.notices).values(values);
      for (const [name, records] of Object.entries(rows)) {
        const [{ value }] = await tx.select({ value: count() }).from(schema[name]);
        if (value !== records.length) throw new Error(`Migration count mismatch for ${name}.`);
      }
    }, { isolationLevel: 'serializable' });
    console.log('Migration completed. Counts verified:', Object.fromEntries(Object.entries(rows).map(([name, records]) => [name, records.length])));
    console.log('Existing sessions were not migrated; users must sign in again after cutover.');
  } finally {
    snapshot?.close();
    source?.close();
    await pool.end();
    await rm(tempDir, { recursive: true, force: true });
  }
}
main().catch(() => { console.error('Migration failed. Check destination state before retrying.'); process.exitCode = 1; });
