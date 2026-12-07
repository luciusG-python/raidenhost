const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { spawn } = require('node:child_process');
const ipaddr = require('ipaddr.js');

function publicIp(ip) {
  try {
    let address = ipaddr.parse(ip);
    if (address.kind() === 'ipv6' && address.isIPv4MappedAddress()) address = address.toIPv4Address();
    return address.range() === 'unicast';
  } catch { return false; }
}
async function resolveAddress(host, allowPrivate, timeout) {
  const clean = host.replace(/^\[|\]$/g, '');
  const family = net.isIP(clean);
  let timer;
  const addresses = family ? [{ address: clean, family }] : await Promise.race([
    dns.lookup(clean, { all: true, verbatim: true }),
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('DNS timeout')), timeout); }),
  ]).finally(() => clearTimeout(timer));
  if (!addresses.length || (!allowPrivate && addresses.some(item => !publicIp(item.address)))) throw new Error('Address is private or unavailable');
  return addresses[0];
}
function tcp(host, port, timeout) {
  return new Promise(resolve => {
    const started = Date.now();
    const socket = net.createConnection({ host, port });
    let finished = false;
    const timer = setTimeout(() => finish(false), timeout);
    function finish(ok) { if (finished) return; finished = true; clearTimeout(timer); socket.destroy(); resolve({ ok, latency: ok ? Date.now() - started : null }); }
    socket.on('connect', () => finish(true));
    socket.on('error', () => finish(false));
  });
}
async function httpCheck(service) {
  const url = new URL(service.target);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('Invalid HTTP target');
  const address = await resolveAddress(url.hostname, service.allow_private === 1, service.timeout);
  return new Promise(resolve => {
    const started = Date.now();
    let finished = false, bytes = 0, body = '';
    const request = (url.protocol === 'https:' ? https : http).request(url, {
      method: 'GET', lookup: (_host, _opts, callback) => callback(null, address.address, address.family),
      headers: { 'User-Agent': 'RaidenStatus/1.0' },
    }, response => {
      const statusOk = service.expected_status ? response.statusCode === service.expected_status : response.statusCode >= 200 && response.statusCode < 400;
      if (!service.keyword) { response.resume(); finish(statusOk); return; }
      response.setEncoding('utf8');
      response.on('data', chunk => { bytes += Buffer.byteLength(chunk); body += chunk; if (bytes > 1024 * 1024) { response.destroy(); finish(false); } });
      response.on('end', () => finish(statusOk && body.includes(service.keyword)));
      response.on('error', () => finish(false));
    });
    const timer = setTimeout(() => { request.destroy(); finish(false); }, service.timeout);
    function finish(ok) { if (finished) return; finished = true; clearTimeout(timer); resolve({ ok, latency: ok ? Date.now() - started : null }); }
    request.on('error', () => finish(false));
    request.end();
  });
}
function ping(address, timeout) {
  return new Promise(resolve => {
    const started = Date.now(); let stderr = '', finished = false;
    const child = spawn('ping', ['-n', '-c', '1', '-W', String(Math.max(1, Math.ceil(timeout / 1000))), address], { stdio: ['ignore', 'ignore', 'pipe'] });
    const timer = setTimeout(() => { child.kill(); finish({ ok: false, latency: null }); }, timeout + 1000);
    function finish(result) { if (finished) return; finished = true; clearTimeout(timer); resolve(result); }
    child.stderr.on('data', chunk => { if (stderr.length < 1000) stderr += chunk.toString().slice(0, 1000 - stderr.length); });
    child.on('error', () => finish({ unavailable: true }));
    child.on('close', code => finish(code === 0 ? { ok: true, latency: Date.now() - started } : /permission|not permitted/i.test(stderr) || code === 127 ? { unavailable: true } : { ok: false, latency: null }));
  });
}
async function check(service) {
  try {
    if (!Number.isInteger(service.timeout) || service.timeout < 1000 || service.timeout > 30000) throw new Error('Invalid timeout');
    if (service.type === 'http') return await httpCheck(service);
    if (!['ping', 'tcp'].includes(service.type) || !/^(?=.{1,253}$)[a-zA-Z0-9][a-zA-Z0-9.:-]*$/.test(service.target)) throw new Error('Invalid target');
    if ((service.type === 'tcp' || service.port != null) && (!Number.isInteger(service.port) || service.port < 1 || service.port > 65535)) throw new Error('Invalid port');
    const address = await resolveAddress(service.target, true, service.timeout);
    if (service.type === 'tcp') return await tcp(address.address, service.port, service.timeout);
    const result = await ping(address.address, service.timeout);
    return result.unavailable && service.port ? tcp(address.address, service.port, service.timeout) : result.unavailable ? { ok: false, latency: null } : result;
  } catch { return { ok: false, latency: null }; }
}
function transition(current, result, timestamp) {
  const failures = result.ok ? 0 : current.failures + 1;
  const status = result.ok ? 'operational' : failures >= 3 ? 'down' : 'degraded';
  return {
    failures, status, latency: result.latency, last_check: timestamp,
    up_since: result.ok ? (['operational', 'degraded'].includes(current.status) ? current.up_since || timestamp : timestamp) : status === 'down' ? null : current.up_since,
    down_since: status === 'down' ? current.down_since || timestamp : null,
  };
}
function isDue(service, timestamp) {
  return !service.paused && (service.last_check === null || timestamp - service.last_check >= service.interval_seconds * 1000);
}
module.exports = { check, publicIp, transition, isDue };
