const { pgTable, serial, integer, bigint, text, primaryKey } = require('drizzle-orm/pg-core');

const admins = pgTable('raiden_admins', {
  id: serial('id').primaryKey(), username: text('username').notNull(),
  password_hash: text('password_hash').notNull(), must_change: integer('must_change').notNull(),
});
const categories = pgTable('raiden_categories', {
  id: serial('id').primaryKey(), name: text('name').notNull(),
  description: text('description').notNull(), sort_order: integer('sort_order').notNull(),
});
const services = pgTable('raiden_services', {
  id: serial('id').primaryKey(), category_id: integer('category_id').notNull(),
  name: text('name').notNull(), type: text('type').notNull(), target: text('target').notNull(),
  port: integer('port'), expected_status: integer('expected_status'), keyword: text('keyword').notNull(),
  timeout: integer('timeout').notNull(), interval_seconds: integer('interval_seconds').notNull(),
  allow_private: integer('allow_private').notNull(), paused: integer('paused').notNull(),
  sort_order: integer('sort_order').notNull(), status: text('status').notNull(),
  failures: integer('failures').notNull(), latency: integer('latency'),
  last_check: bigint('last_check', { mode: 'number' }), up_since: bigint('up_since', { mode: 'number' }),
  down_since: bigint('down_since', { mode: 'number' }), lease_token: text('lease_token'),
  lease_until: bigint('lease_until', { mode: 'number' }),
});
const checks = pgTable('raiden_checks', {
  id: serial('id').primaryKey(), service_id: integer('service_id').notNull(),
  checked_at: bigint('checked_at', { mode: 'number' }).notNull(),
  success: integer('success').notNull(), latency: integer('latency'),
});
const dailyChecks = pgTable('raiden_daily_checks', {
  service_id: integer('service_id').notNull(), day: text('day').notNull(),
  total: integer('total').notNull(), successful: integer('successful').notNull(),
}, table => [primaryKey({ columns: [table.service_id, table.day] })]);
const incidents = pgTable('raiden_incidents', {
  id: serial('id').primaryKey(), service_id: integer('service_id'), service_name: text('service_name').notNull(),
  started: bigint('started', { mode: 'number' }).notNull(), resolved: bigint('resolved', { mode: 'number' }),
});
const notices = pgTable('raiden_notices', {
  id: serial('id').primaryKey(), title: text('title').notNull(), body: text('body').notNull(),
  created: bigint('created', { mode: 'number' }).notNull(),
});
const sessions = pgTable('raiden_sessions', {
  token_hash: text('token_hash').primaryKey(), admin_id: integer('admin_id').notNull(),
  expires: bigint('expires', { mode: 'number' }).notNull(),
});
const loginAttempts = pgTable('raiden_login_attempts', {
  key: text('key').primaryKey(), attempts: integer('attempts').notNull(),
  window_start: bigint('window_start', { mode: 'number' }).notNull(),
});
module.exports = { admins, categories, services, checks, dailyChecks, incidents, notices, sessions, loginAttempts };
