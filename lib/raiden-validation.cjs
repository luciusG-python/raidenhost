function fail(message = 'Invalid request') { const error = new Error(message); error.status = 400; throw error; }
function fields(body, allowed) {
  if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).some(key => !allowed.includes(key))) fail();
}
function integer(value, min, max, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  if ((typeof value !== 'string' && typeof value !== 'number') || (typeof value === 'string' && !/^-?\d+$/.test(value))) fail();
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < min || number > max) fail();
  return number;
}
function text(value, max, required = false) {
  if (typeof value !== 'string' || value.length > max || (required && !value.trim())) fail();
  return value.trim();
}
function category(body) {
  fields(body, ['name', 'description', 'sort_order']);
  return { name: text(body.name, 100, true), description: text(body.description ?? '', 500), sort_order: integer(body.sort_order, -2147483648, 2147483647, 0) };
}
function service(body) {
  fields(body, ['category_id', 'name', 'type', 'target', 'port', 'expected_status', 'keyword', 'timeout', 'interval_seconds', 'allow_private', 'paused', 'sort_order']);
  const category_id = integer(body.category_id, 1, 2147483647, null);
  const name = text(body.name, 100, true);
  if (!category_id || !['http', 'tcp', 'ping'].includes(body.type)) fail('Invalid service');
  const target = text(body.target, 2048, true);
  if (body.type === 'http') {
    let url; try { url = new URL(target); } catch { fail('Enter a valid HTTP URL'); }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) fail('Only HTTP(S) URLs without credentials are allowed');
  } else if (!/^(?=.{1,253}$)[a-zA-Z0-9][a-zA-Z0-9.:-]*$/.test(target)) fail('Enter a valid hostname or IP');
  const port = integer(body.port, 1, 65535, null);
  if (body.type === 'tcp' && port === null) fail('A TCP port is required');
  if (body.allow_private !== undefined && typeof body.allow_private !== 'boolean') fail();
  if (body.paused !== undefined && typeof body.paused !== 'boolean') fail();
  const keyword = body.keyword ?? '';
  if (typeof keyword !== 'string' || keyword.length > 200) fail();
  return { category_id, name, type: body.type, target, port, expected_status: integer(body.expected_status, 100, 599, null), keyword, timeout: integer(body.timeout, 1000, 30000, 5000), interval_seconds: integer(body.interval_seconds, 10, 86400, 30), allow_private: body.allow_private ? 1 : 0, paused: body.paused ? 1 : 0, sort_order: integer(body.sort_order, -2147483648, 2147483647, 0) };
}
function notice(body) { fields(body, ['title', 'body']); return { title: text(body.title, 120, true), body: text(body.body, 2000, true) }; }
module.exports = { fields, integer, category, service, notice, fail };
