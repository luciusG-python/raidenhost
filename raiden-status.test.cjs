const test = require('node:test');
const assert = require('node:assert/strict');
const { buildStatus } = require('./lib/raiden-status.cjs');

function fixture(overrides = {}) {
  const now = Date.UTC(2026, 0, 1, 12);
  const service = { id: 1, category_id: 1, name: 'API', type: 'http', paused: 0, status: 'operational', latency: 12, last_check: now, up_since: now, down_since: null, sort_order: 0, interval_seconds: 30, ...overrides };
  const data = { categoryRows: [{ id: 1, name: 'Application', description: '', sort_order: 0 }], serviceRows: [service], dailyRows: [], incidentRows: [], publicIncidents: [], noticeRows: [], rolling: {} };
  return buildStatus(data, now);
}
test('reports unknown instead of stale operational status', () => {
  const result = fixture({ last_check: 0 });
  assert.equal(result.overall, 'unknown');
  assert.equal(result.categories[0].services[0].status, 'unknown');
  assert.equal('interval_seconds' in result.categories[0].services[0], false);
});
test('reports fresh operational and down states', () => {
  assert.equal(fixture().overall, 'operational');
  assert.equal(fixture({ status: 'down' }).overall, 'major');
  assert.equal(fixture({ paused: 1 }).overall, 'unknown');
});
