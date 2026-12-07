const { and, asc, count, desc, gte, isNull, or, sum } = require('drizzle-orm');
const { categories, services, checks, dailyChecks, incidents, notices } = require('./raiden-schema.cjs');
const DAY = 86400000;
const percent = rows => {
  const total = rows.reduce((value, row) => value + Number(row.total), 0);
  const successful = rows.reduce((value, row) => value + Number(row.successful || 0), 0);
  return total ? Math.round(successful / total * 10000) / 100 : null;
};

function buildStatus({ categoryRows, serviceRows, dailyRows, incidentRows, publicIncidents, noticeRows, rolling }, now) {
  const publicServices = serviceRows.map(service => {
    const { interval_seconds, ...publicService } = service;
    if (!service.paused && (service.last_check === null || now - service.last_check > Math.max(90000, interval_seconds * 3000))) publicService.status = 'unknown';
    publicService.uptime = Object.fromEntries([1, 7, 30, 90].map(days => [days, percent((rolling[days] || []).filter(row => row.service_id === service.id))]));
    publicService.history = Array.from({ length: 90 }, (_, index) => {
      const today = new Date(now);
      const day = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - 89 + index)).toISOString().slice(0, 10);
      const record = dailyRows.find(row => row.service_id === service.id && row.day === day);
      const start = Date.parse(`${day}T00:00:00Z`), end = Math.min(start + DAY, now);
      const downtime = incidentRows.filter(row => row.service_id === service.id).reduce((value, row) => value + Math.max(0, Math.min(row.resolved || now, end) - Math.max(row.started, start)), 0);
      return { day, uptime: record ? percent([record]) : null, failed: record ? record.total - record.successful : 0, total: record?.total || 0, downtimeMinutes: Math.ceil(downtime / 60000) };
    });
    return publicService;
  });
  const publicCategories = categoryRows.map(category => {
    const members = publicServices.filter(service => service.category_id === category.id);
    const active = members.filter(service => !service.paused);
    const status = active.some(service => service.status === 'down') ? 'down' : active.some(service => service.status === 'degraded') ? 'degraded' : active.length && active.every(service => service.status === 'operational') ? 'operational' : 'unknown';
    return { ...category, services: members, status, uptime: percent(dailyRows.filter(row => active.some(service => service.id === row.service_id))) };
  });
  const active = publicServices.filter(service => !service.paused);
  const down = active.filter(service => service.status === 'down').length;
  const overall = down && down === active.length ? 'major' : down || active.some(service => service.status === 'degraded') ? 'partial' : active.length && active.every(service => service.status === 'operational') ? 'operational' : 'unknown';
  return { overall, categories: publicCategories, incidents: publicIncidents, notices: noticeRows, checkedAt: now };
}
async function readStatus(db, now = Date.now()) {
  const rollingPeriods = [1, 7, 30, 90];
  const [categoryRows, serviceRows, dailyRows, incidentRows, publicIncidents, noticeRows, ...rollingRows] = await Promise.all([
    db.select().from(categories).orderBy(asc(categories.sort_order), asc(categories.id)),
    db.select({ id: services.id, category_id: services.category_id, name: services.name, type: services.type, paused: services.paused, status: services.status, latency: services.latency, last_check: services.last_check, up_since: services.up_since, down_since: services.down_since, sort_order: services.sort_order, interval_seconds: services.interval_seconds }).from(services).orderBy(asc(services.sort_order), asc(services.id)),
    db.select().from(dailyChecks).where(gte(dailyChecks.day, new Date(now - 90 * DAY).toISOString().slice(0, 10))),
    db.select({ service_id: incidents.service_id, started: incidents.started, resolved: incidents.resolved }).from(incidents).where(and(or(isNull(incidents.resolved), gte(incidents.resolved, now - 90 * DAY)))),
    db.select().from(incidents).where(or(gte(incidents.started, now - 90 * DAY), isNull(incidents.resolved))).orderBy(desc(incidents.started)).limit(50),
    db.select().from(notices).orderBy(desc(notices.created)).limit(20),
    ...rollingPeriods.map(days => db.select({ service_id: checks.service_id, total: count(), successful: sum(checks.success) }).from(checks).where(gte(checks.checked_at, now - days * DAY)).groupBy(checks.service_id)),
  ]);
  const rolling = Object.fromEntries(rollingPeriods.map((days, index) => [days, rollingRows[index]]));
  return buildStatus({ categoryRows, serviceRows, dailyRows, incidentRows, publicIncidents, noticeRows, rolling }, now);
}
module.exports = { readStatus, buildStatus };
