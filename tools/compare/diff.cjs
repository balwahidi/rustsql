// Differential runner: node diff.cjs <file.sql> [--port N] [--db name] [--all] [--unordered]
// Statements are separated by lines containing only "--;;" OR, if none are present, by ';' at end of line.
// "-- @conn NAME" on its own line switches the logical connection (default "main").
// Runs each statement on MySQL 8.4.9 (127.0.0.1:33984 root/no password) and RustSQL
// (127.0.0.1:<port>, user app, password auditpass) in a freshly created database; prints differences.
const path = require('path');
const fs = require('fs');
const mysql = require('mysql2/promise');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const flag = (n) => args.includes(n);
const file = args[0];
const port = +opt('--port', 34100);
const db = opt('--db', 'd_' + path.basename(file).replace(/\W/g, '_') + '_' + process.pid);
const text = fs.readFileSync(file, 'utf8');
const items = [];
let conn = 'main', buf = [];
const explicit = /^--;;\s*$/m.test(text);
const flush = () => { const s = buf.join('\n').trim().replace(/;\s*$/, ''); buf = []; if (s) items.push({ conn, sql: s }); };
for (const line of text.split(/\r?\n/)) {
  const m = line.match(/^-- @conn (\w+)/);
  if (m) { flush(); conn = m[1]; continue; }
  if (explicit) { if (/^--;;\s*$/.test(line)) flush(); else buf.push(line); }
  else { if (/^\s*--( |$)/.test(line)) continue; buf.push(line); if (/;\s*$/.test(line)) flush(); }
}
flush();
const norm = (v) => v === null ? null : Buffer.isBuffer(v) ? 'x' + v.toString('hex') : typeof v === 'object' ? JSON.stringify(v) : String(v);
async function run(cfg) {
  const conns = {}; const out = [];
  const get = async (n, withDb = true) => conns[n] ??= await mysql.createConnection({ ...cfg, database: withDb ? db : undefined, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true, decimalNumbers: false, connectTimeout: 5000 });
  const admin = await mysql.createConnection({ ...cfg, dateStrings: true });
  await admin.query('CREATE DATABASE `' + db + '`');
  for (const it of items) {
    try {
      const c = await get(it.conn);
      const p = c.query({ sql: it.sql, rowsAsArray: true });
      const [r, f] = await Promise.race([p, new Promise((_, j) => setTimeout(() => j(Object.assign(new Error('TIMEOUT 8s'), { errno: -1 })), 8000))]);
      if (Array.isArray(r)) out.push({ cols: (f || []).map(x => x && x.name), types: (f || []).map(x => x && x.columnType), rows: r.map(x => Array.isArray(x) ? x.map(norm) : JSON.stringify(x)) });
      else out.push({ affected: r.affectedRows, insertId: String(r.insertId), warnings: r.warningStatus });
    } catch (e) {
      out.push({ errno: e.errno ?? e.code, state: e.sqlState, msg: e.message });
      if (e.fatal || e.errno === -1) { try { conns[it.conn].destroy(); } catch {} delete conns[it.conn]; }
    }
  }
  try { await admin.query('DROP DATABASE `' + db + '`'); } catch (e) { console.log('drop db failed', e.message); }
  for (const c of [admin, ...Object.values(conns)]) c.destroy();
  return out;
}
(async () => {
  const [m, r] = await Promise.all([
    run({ host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' }),
    run({ host: '127.0.0.1', port, user: 'app', password: 'auditpass' })]);
  let diffs = 0;
  const show = (o) => o.errno !== undefined ? `ERR ${o.errno}/${o.state} ${o.msg}` : o.rows ? `${JSON.stringify(o.cols)} ${JSON.stringify(o.rows).slice(0, 1500)} (${o.rows.length} rows)` : `OK affected=${o.affected} id=${o.insertId} warn=${o.warnings}`;
  const key = (o) => {
    if (o.errno !== undefined) return 'E' + o.errno;
    if (o.rows) { const rows = o.rows.map(x => JSON.stringify(x)); if (flag('--unordered')) rows.sort(); return 'R' + rows.join('\n'); }
    return `A${o.affected}/${o.insertId}`;
  };
  items.forEach((it, i) => {
    const same = key(m[i]) === key(r[i]);
    if (!same) diffs++;
    if (!same || flag('--all')) console.log(`${same ? 'same' : 'DIFF'} #${i + 1} [${it.conn}] ${it.sql}\n   mysql:   ${show(m[i])}\n   rustsql: ${show(r[i])}`);
  });
  console.log(`${items.length} statements, ${diffs} differences`);
})().catch(e => { console.error('harness failure:', e); process.exit(2); });
