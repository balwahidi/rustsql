// Shared helpers: run the same mysql2 work on MySQL 8.4.9 (ref) and RustSQL (rs).
const mysql = require('mysql2/promise');
const PORT = +(process.env.RSPORT || 34171);
const REF = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' };
const RS = { host: '127.0.0.1', port: PORT, user: 'app', password: 'auditpass' };

async function setupDb(name) {
  // same database name on both servers
  for (const cfg of [REF, RS]) {
    const c = await mysql.createConnection(cfg);
    await c.query('DROP DATABASE IF EXISTS `' + name + '`');
    await c.query('CREATE DATABASE `' + name + '`');
    await c.end();
  }
}
async function dropDb(name) {
  for (const cfg of [REF, RS]) {
    const c = await mysql.createConnection(cfg);
    try { await c.query('DROP DATABASE IF EXISTS `' + name + '`'); } catch (e) { console.log('drop failed', e.message); }
    await c.end();
  }
}

// type-preserving serialisation
function ser(v) {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  if (Buffer.isBuffer(v)) return `Buffer[${v.length}]:${v.length > 40 ? v.subarray(0, 20).toString('hex') + '..' + require('crypto').createHash('md5').update(v).digest('hex') : v.toString('hex')}`;
  if (v instanceof Date) return 'Date:' + (isNaN(v) ? 'Invalid' : v.toISOString());
  if (typeof v === 'bigint') return 'bigint:' + v;
  if (typeof v === 'string') return v.length > 80 ? `string[${v.length}]:${require('crypto').createHash('md5').update(v).digest('hex')}` : 'string:' + JSON.stringify(v);
  if (typeof v === 'number') return 'number:' + (Object.is(v, -0) ? '-0' : v);
  if (typeof v === 'boolean') return 'boolean:' + v;
  if (Array.isArray(v)) return '[' + v.map(ser).join(',') + ']';
  return 'object:{' + Object.keys(v).map(k => JSON.stringify(k) + ':' + ser(v[k])).join(',') + '}';
}
function meta(f) {
  return { name: f.name, type: f.columnType, charset: f.characterSet, flags: f.flags, dec: f.decimals, len: f.columnLength, table: f.table, orgTable: f.orgTable, orgName: f.orgName, schema: f.schema };
}
function show(o) {
  if (o.err) return 'ERR ' + o.err;
  return o.text;
}
// run fn(conn) on both and return [ref, rs]
async function both(fn, opts = {}, db) {
  const out = [];
  for (const cfg of [REF, RS]) {
    let c;
    try {
      c = await mysql.createConnection({ ...cfg, database: db, ...opts });
      out.push({ ok: await fn(c, cfg) });
    } catch (e) {
      out.push({ err: `${e.errno ?? e.code} ${e.sqlState ?? ''} ${e.message}` });
    } finally { if (c) { try { await c.end(); } catch {} c.destroy(); } }
  }
  return out;
}
module.exports = { mysql, REF, RS, PORT, setupDb, dropDb, ser, meta, both };
