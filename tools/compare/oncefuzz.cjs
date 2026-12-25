// How often the arguments of functions and comparisons are evaluated, beside MySQL: each of them
// counts in LAST_INSERT_ID or a user variable. Usage as datefuzz.cjs.
'use strict';
const mysql = require('mysql2/promise');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const PORT = +opt('--port', 34100), OLD = +opt('--old', 0), COUNT = +opt('--count', 4000);
let seed = +opt('--seed', 1); const FIRST = seed;
const R = () => { seed = (seed + 0x6d2b79f5) | 0; let x = Math.imul(seed ^ (seed >>> 15), 1 | seed); x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x; return ((x ^ (x >>> 14)) >>> 0) / 4294967296; };
const N = (n) => Math.floor(R() * n), P = (a) => a[N(a.length)], chance = (p) => R() < p;
let calls = 0;
// Values that count their evaluation: a number, a string, a date, or NULL.
const V = ['20240105', '20240106', "'2024-01-05'", "DATE '2024-01-05'", "TIMESTAMP '2024-01-05 10:00:00'", 'NULL', 'd', 'dt', '1', '0', "TIME '10:00:00'"];
const leaf = () => { if (chance(0.3)) return P(V); calls++; return `IF((@n := @n + 1) > 0, ${P(V)}, ${P(V)})`; };
const other = () => { if (chance(0.3)) return P(V); calls++; return P([`(LAST_INSERT_ID(LAST_INSERT_ID() + 1) + ${P(['20240100', '0', '1'])})`, `NULLIF(LAST_INSERT_ID(LAST_INSERT_ID() + 1), 0)`, `ELT(LAST_INSERT_ID(LAST_INSERT_ID() + 1) > 0, ${P(V)})`, `COALESCE(${P(V)}, LAST_INSERT_ID(LAST_INSERT_ID() + 1))`]); };
const val = (d) => {
  if (d <= 0) return chance(0.6) ? other() : leaf();
  switch (N(10)) {
    case 0: return `COALESCE(${val(d - 1)}, ${val(d - 1)})`;
    case 1: return `IFNULL(${val(d - 1)}, ${val(d - 1)})`;
    case 2: case 3: return `NULLIF(${val(d - 1)}, ${val(d - 1)})`;
    case 4: return `IF(${cond(d - 1)}, ${val(d - 1)}, ${val(d - 1)})`;
    case 5: return `CASE ${val(d - 1)} WHEN ${val(d - 1)} THEN ${val(d - 1)} WHEN ${val(0)} THEN ${val(0)} ELSE ${val(d - 1)} END`;
    case 6: return `${P(['GREATEST', 'LEAST'])}(${val(d - 1)}, ${val(d - 1)})`;
    case 7: return `(+${val(d - 1)})`;
    case 8: return `CAST(${val(d - 1)} AS ${P(['CHAR', 'SIGNED', 'DECIMAL(20,3)', 'DATETIME'])})`;
    default: return val(0);
  }
};
const cond = (d) => {
  switch (N(6)) {
    case 0: case 1: return `(${val(d)} ${P(['=', '<=>', '<', '>', '<>'])} ${val(d)})`;
    case 2: return `(${val(d)} BETWEEN ${val(d - 1)} AND ${val(d - 1)})`;
    case 3: case 4: return `(${val(d)} IN (${val(d - 1)}, ${val(d - 1)}, ${val(0)}))`;
    default: return `((${val(d)}, ${val(0)}) = (${val(d - 1)}, ${val(0)}))`;
  }
};
const cfg = (port, user, password) => ({ host: '127.0.0.1', port, user, password, charset: 'utf8mb4_0900_ai_ci', dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
(async () => {
  const servers = [cfg(+(process.env.MYSQL_PORT || 33984), 'root', ''), cfg(PORT, 'app', 'auditpass')];
  if (OLD) servers.push(cfg(OLD, 'app', 'auditpass'));
  const conns = [], db = `oncefuzz_${PORT}_${FIRST}`, stats = {}, shown = {};
  for (const s of servers) {
    const c = await mysql.createConnection(s); conns.push(c);
    for (const q of [`DROP DATABASE IF EXISTS ${db}`, `CREATE DATABASE ${db}`, `USE ${db}`, 'CREATE TABLE t (id INT PRIMARY KEY, d DATE, dt DATETIME)', "INSERT INTO t VALUES (1, '2024-01-05', '2024-01-05 10:00:00'), (2, NULL, '2024-01-06 00:00:00'), (3, '2023-12-31', NULL)"]) await c.query(q);
  }
  for (let k = 0; k < COUNT; k++) {
    calls = 0;
    const e = chance(0.5) ? cond(1 + N(2)) : val(1 + N(3));
    const id = 1 + N(3), sql = chance(0.6) ? `SELECT ${e} AS v FROM t WHERE id = ${id}` : `SELECT id FROM t WHERE id = ${id} AND ${e}`;
    const got = await Promise.all(conns.map(async (c) => {
      await c.query('SELECT @n := 0, LAST_INSERT_ID(100)');
      let r;
      try { const [rows] = await c.query({ sql, rowsAsArray: true }); r = JSON.stringify(rows); } catch (x) { if (x.fatal || !x.errno) throw x; return ['E' + x.errno, '']; }
      const [[w]] = await c.query({ sql: 'SHOW COUNT(*) WARNINGS', rowsAsArray: true });
      const [[n]] = await c.query({ sql: 'SELECT @n + 0, LAST_INSERT_ID()', rowsAsArray: true });
      return [r, n.join('/'), String(w[0])];
    }));
    for (const [what, i] of [['count', 1], ['value', 0], ['warnings', 2]]) {
      const [m, r, o] = got.map((g) => g[i]);
      if (what !== 'value' && got.some((g) => g[0][0] === 'E')) continue;
      if (m === r && (!OLD || o === m)) continue;
      const kind = what + (m === r ? ' fixed' : OLD && o === m ? ' ADDED' : ' older');
      stats[kind] = (stats[kind] || 0) + 1;
      if (!/fixed/.test(kind) && (shown[kind] = (shown[kind] || 0) + 1) <= +opt('--show', 6)) console.log(`${kind}: ${sql}\n  mysql ${m}  new ${r}  old ${o}`);
    }
  }
  for (const c of conns) { await c.query(`DROP DATABASE ${db}`); await c.end(); }
  console.log(JSON.stringify({ seed: FIRST, statements: COUNT, ...stats }));
})().catch((e) => { console.error(e); process.exit(1); });
