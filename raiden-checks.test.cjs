const test = require('node:test');
const assert = require('node:assert/strict');
const { check, publicIp, transition, isDue } = require('./lib/raiden-checks.cjs');

test('HTTP address policy rejects loopback, private, and mapped addresses', () => {
  for (const address of ['127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '::ffff:127.0.0.1', 'not-an-address']) assert.equal(publicIp(address), false);
  assert.equal(publicIp('8.8.8.8'), true);
});

test('invalid stored targets fail without invoking network checks', async () => {
  assert.deepEqual(await check({ type: 'http', target: 'http://user:pass@example.com', timeout: 1000 }), { ok: false, latency: null });
  assert.deepEqual(await check({ type: 'ping', target: '-c 4 attacker', timeout: 1000 }), { ok: false, latency: null });
  assert.deepEqual(await check({ type: 'tcp', target: '127.0.0.1', port: 0, timeout: 1000 }), { ok: false, latency: null });
});

test('HTTP checks honor private-address permission on a controlled local server', async () => {
  const server = require('node:http').createServer((_request, response) => response.end('healthy'));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const target = `http://127.0.0.1:${server.address().port}/`;
    const service = { type: 'http', target, timeout: 1000, keyword: 'healthy', expected_status: 200 };
    assert.equal((await check({ ...service, allow_private: 0 })).ok, false);
    assert.equal((await check({ ...service, allow_private: 1 })).ok, true);
    assert.equal((await check({ ...service, allow_private: 1, keyword: 'missing' })).ok, false);
  } finally { await new Promise(resolve => server.close(resolve)); }
});

test('checks transition through degradation and outage to recovery', () => {
  const initial = { status: 'operational', failures: 0, up_since: 100, down_since: null };
  const first = transition(initial, { ok: false, latency: null }, 200);
  assert.equal(first.status, 'degraded');
  assert.equal(first.up_since, 100);
  const second = transition(first, { ok: false, latency: null }, 300);
  const third = transition(second, { ok: false, latency: null }, 400);
  assert.equal(third.status, 'down');
  assert.equal(third.up_since, null);
  assert.equal(third.down_since, 400);
  const recovered = transition(third, { ok: true, latency: 12 }, 500);
  assert.equal(recovered.status, 'operational');
  assert.equal(recovered.failures, 0);
  assert.equal(recovered.up_since, 500);
  assert.equal(recovered.down_since, null);
});

test('scheduler respects intervals and pause state', () => {
  assert.equal(isDue({ paused: 0, last_check: null, interval_seconds: 30 }, 30000), true);
  assert.equal(isDue({ paused: 1, last_check: null, interval_seconds: 30 }, 30000), false);
  assert.equal(isDue({ paused: 0, last_check: 1000, interval_seconds: 30 }, 30999), false);
  assert.equal(isDue({ paused: 0, last_check: 1000, interval_seconds: 30 }, 31000), true);
});
