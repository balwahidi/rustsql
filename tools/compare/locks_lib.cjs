// Shared helper for lock repros.  Usage: node <repro>.cjs <rustsql|mysql>  (PORT env overrides RustSQL port)
const mysql = require('mysql2/promise');
const target = process.argv[2] || 'rustsql';
const PORT = +(process.env.PORT || 34120);
const cfg = target === 'mysql'
  ? { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' }
  : { host: '127.0.0.1', port: PORT, user: 'app', password: 'auditpass' };
const DB = 'locks_' + require('path').basename(process.argv[1], '.cjs').replace(/\W/g, '_');
const t0 = Date.now();
const ts = () => ((Date.now() - t0) / 1000).toFixed(2).padStart(6);
const conns = [];
async function conn(name, db = DB) {
  const c = await mysql.createConnection({ ...cfg, database: db || undefined, connectTimeout: 5000 });
  c.label = name; conns.push(c); c.on('error', () => {});
  return c;
}
// Run a statement, never wait longer than `limit` ms; returns a printable result and logs it.
async function q(c, sql, { quiet = false, limit = 15000 } = {}) {
  let out;
  try {
    const p = c.query(sql);
    p.catch(() => {});
    const [r] = await Promise.race([p, new Promise((_, j) => setTimeout(() => j(Object.assign(new Error('CLIENT-TIMEOUT ' + limit + 'ms (hang)'), { errno: 'HANG' })), limit).unref())]);
    out = { ok: true, rows: Array.isArray(r) ? r.map(x => ({ ...x })) : undefined, affected: r.affectedRows };
  } catch (e) {
    out = { ok: false, errno: e.errno ?? e.code, msg: e.message };
  }
  if (!quiet) console.log(`${ts()} [${c.label}] ${sql.slice(0, 120)}  -> ` + (out.ok ? (out.rows ? JSON.stringify(out.rows).slice(0, 600) : 'OK affected=' + out.affected) : `ERR ${out.errno} ${out.msg}`));
  return out;
}
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function setup(stmts) {
  const a = await conn('admin', null);
  await q(a, `DROP DATABASE IF EXISTS ${DB}`, { quiet: true });
  await q(a, `CREATE DATABASE ${DB}`, { quiet: true });
  await q(a, `USE ${DB}`, { quiet: true });
  for (const s of stmts) { const r = await q(a, s, { quiet: true }); if (!r.ok) console.log('SETUP FAIL', s, r.msg); }
  return a;
}
async function done(admin) {
  for (const c of conns) if (c !== admin) c.destroy();
  await sleep(200);
  if (admin) await q(admin, `DROP DATABASE IF EXISTS ${DB}`, { quiet: true, limit: 8000 });
  for (const c of conns) c.destroy();
  setTimeout(() => process.exit(0), 100);
}
module.exports = { conn, q, sleep, setup, done, ts, target, DB };
