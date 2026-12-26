// Random statements with dates, times, years, numbers and strings next to each other, against
// MySQL and two builds of RustSQL: a difference that only the new build has was added by it.
// node datefuzz.cjs --port 34100 [--old 34102] [--seed 1] [--count 4000] [--out file.jsonl] [--plain | --prepared]
// --plain makes no parameters, --prepared makes only prepared statements with at least one parameter.
// 'MySQL differs': MySQL gives another answer to the same statement on the table with or without
// indexes, and that one is ours. 'format': the values are equal but written with other digits.
// 'day stored': MySQL stores a DATE column in a BIGINT with the time 000000, an expression without.
'use strict';
const mysql = require('./typed.cjs');
const fs = require('fs');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
// --plain: no statement has parameters.
const PLAIN = args.includes('--plain');
const PORT = +opt('--port', 34100), OLD = +opt('--old', 0), COUNT = +opt('--count', 4000);
let seed = +opt('--seed', 1);
const PREPARED = args.includes('--prepared');
const FIRST = seed, OUT = opt('--out', `datefuzz_${PORT}_${seed}.jsonl`);
const R = () => { seed = (seed + 0x6d2b79f5) | 0; let x = Math.imul(seed ^ (seed >>> 15), 1 | seed); x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x; return ((x ^ (x >>> 14)) >>> 0) / 4294967296; };
const N = (n) => Math.floor(R() * n);
const P = (a) => a[N(a.length)];
const chance = (p) => R() < p;

const COLS = ['d', 'dt', 'dt3', 'ts', 'tm', 'tm3', 'y', 'i', 'bi', 'dc', 'db', 's'];
const DATES = ['d', 'dt', 'dt3', 'ts', 'd', 'dt'];
const TIMES = ['tm', 'tm3'];
const DDL = (name, keys) => `CREATE TABLE ${name} (id INT PRIMARY KEY, d DATE, dt DATETIME, dt3 DATETIME(3), ts TIMESTAMP NULL, tm TIME, tm3 TIME(3), y YEAR, i INT, bi BIGINT, dc DECIMAL(20,3), db DOUBLE, s VARCHAR(30)${keys})`;
const KEYS = `, KEY (d), KEY (dt), KEY (tm), KEY (y), KEY (bi), KEY (s), KEY e1 ((IFNULL(d, dt))), KEY e2 ((COALESCE(dt, d))), KEY e3 ((NULLIF(dt, d))), KEY e4 ((IF(i > 5, d, dt))), KEY e5 ((d + INTERVAL 1 DAY)), KEY e6 ((dt + INTERVAL 1 DAY)), KEY e7 ((CAST(dt AS TIME))), KEY e8 ((DATE(dt))), KEY e9 ((IFNULL(d, d + INTERVAL 1 DAY)))`;
const INDEXED = ['IFNULL(d, dt)', 'COALESCE(dt, d)', 'NULLIF(dt, d)', 'IF(i > 5, d, dt)', 'd + INTERVAL 1 DAY', 'dt + INTERVAL 1 DAY', 'CAST(dt AS TIME)', 'DATE(dt)', 'IFNULL(d, d + INTERVAL 1 DAY)'];
const V = {
  d: ['2024-01-05', '2024-01-06', '2023-12-31', '1970-01-02', '2024-02-29'],
  dt: ['2024-01-05 00:00:00', '2024-01-05 10:00:00', '2023-12-31 23:59:59', '2024-01-06 00:00:00', '2024-02-29 12:30:00'],
  dt3: ['2024-01-05 00:00:00.000', '2024-01-05 10:00:00.500', '2024-01-06 00:00:00.000'],
  tm: ['00:00:00', '10:00:00', '-01:00:00', '12:30:00', '23:59:59', '24:00:00'],
  tm3: ['10:00:00.500', '10:00:00.000', '00:00:00.000', '12:30:00.250'],
  y: ['2024', '2023', '1970', '2005'],
  i: ['0', '1', '7', '2024', '20240105', '100000', '240105'],
  bi: ['20240105', '20240105000000', '20240105100000', '2024', '100000', '-10000'],
  dc: ['20240105.000', '20240105100000.500', '100000.500', '2024.000', '1.500'],
  db: ['20240105', '20240105100000', '100000.5', '2024', '0'],
  s: ["2024-01-05", '20240105', '2024-01-05 10:00:00', '10:00:00', '2024', 'x', '', '2024-1-5', '100000'],
};
V.ts = V.dt;
const row = (id) => `(${[id, ...COLS.map((c) => (chance(0.15) ? 'NULL' : `'${P(V[c])}'`))].join(',')})`;

const moment = (t) => { const m = /^(\d+)-(\d+)-(\d+)(?: (\d+):(\d+):(\d+))?/.exec(t); return { y: +m[1], m: +m[2], d: +m[3], h: +(m[4] || 0), i: +(m[5] || 0), s: +(m[6] || 0) }; };
// A constant: its text in a statement, and as a parameter.
function constant(kind) {
  kind = kind || P(['num', 'num', 'num', 'str', 'str', 'date', 'datetime', 'time', 'null']);
  if (kind === 'num') {
    const t = P(['20240105', '20240105', '20240105000000', '20240105100000', '240105', '2024', '100000', '0', '1', '20240106', '20231231', '20240105.5', '20240105100000.5', '99999999', '20249999', '100000.5', '-10000', '20240105e0', '7']);
    if (/e/.test(t)) return { sql: t, param: +t };
    if (/\./.test(t)) return { sql: t, param: chance(0.5) ? { typed: 'decimal', value: t } : +t };
    return { sql: t, param: P([+t, { typed: 'int', value: t }, { typed: 'int', value: t }, { typed: 'decimal', value: t }]) };
  }
  if (kind === 'str') { const t = P([...V.s, '2024-01-05 00:00:00', '2024-01-06', '20240105100000', '10:00', '10:00:00.5', '240105']); return { sql: `'${t}'`, param: { typed: 'string', value: t } }; }
  if (kind === 'date') { const t = P(V.d); return { sql: `DATE '${t}'`, param: { typed: 'date', value: moment(t) } }; }
  if (kind === 'datetime') { const t = P(V.dt); return { sql: `TIMESTAMP '${t}'`, param: { typed: 'datetime', value: moment(t) } }; }
  if (kind === 'time') { const t = P(['10:00:00', '00:00:00', '12:30:00']); const [h, i, s] = t.split(':').map(Number); return { sql: `TIME '${t}'`, param: { typed: 'time', value: { h, i, s } } }; }
  return { sql: 'NULL', param: null };
}
// Expressions are arrays of texts and constants.
const C = (k) => [constant(k)];
const T = (parts, ...es) => parts.reduce((out, t, k) => [...out, t, ...(k < es.length ? es[k] : [])], []);
let prefix = '', names = COLS;
const column = (set) => { const c = P(set || names); return [names.includes(c) ? prefix + c : prefix + P(names)]; };
function dateExpr(depth) {
  switch (depth <= 0 ? N(3) : N(16)) {
    case 0: case 1: case 2: return column(DATES);
    case 3: return T(['(', ' + INTERVAL 1 DAY)'], dateExpr(depth - 1));
    case 4: return T(['DATE(', ')'], dateExpr(depth - 1));
    case 5: return T(['CAST(', ' AS DATETIME)'], dateExpr(depth - 1));
    case 6: return T(['TIMESTAMP(', ')'], dateExpr(depth - 1));
    case 7: return T(['IFNULL(', ', ', ')'], dateExpr(depth - 1), dateExpr(depth - 1));
    case 8: return T(['COALESCE(', ', ', ')'], dateExpr(depth - 1), dateExpr(depth - 1));
    case 9: return T(['NULLIF(', ', ', ')'], dateExpr(depth - 1), expr(depth - 1));
    case 10: return T(['IF(', ', ', ', ', ')'], cond(depth - 2), dateExpr(depth - 1), dateExpr(depth - 1));
    case 11: return T(['CASE WHEN ', ' THEN ', ' ELSE ', ' END'], cond(depth - 2), dateExpr(depth - 1), dateExpr(depth - 1));
    case 12: return T(['GREATEST(', ', ', ')'], dateExpr(depth - 1), dateExpr(depth - 1));
    case 13: return T(['+', ''], dateExpr(depth - 1));
    case 14: return prefix ? dateExpr(depth - 1) : [P(INDEXED)].map((t) => (names === COLS ? t : prefix + P(names)));
    default: return C(P(['date', 'datetime']));
  }
}
function expr(depth) {
  switch (depth <= 0 ? N(5) : N(17)) {
    case 0: case 1: return column();
    case 2: case 3: return C();
    case 4: case 5: case 6: return dateExpr(depth);
    case 7: return T([P(['IFNULL(', 'COALESCE(', 'NULLIF(', 'GREATEST(', 'LEAST(']), ', ', ')'], expr(depth - 1), expr(depth - 1));
    case 8: return T(['IF(', ', ', ', ', ')'], cond(depth - 2), expr(depth - 1), expr(depth - 1));
    case 9: return T(['CASE ', ' WHEN ', ' THEN ', ' ELSE ', ' END'], expr(depth - 1), expr(depth - 1), expr(depth - 1), expr(depth - 1));
    case 10: return T(['+', ''], expr(depth - 1));
    case 11: return column(TIMES);
    case 12: return T(['TIME(', ')'], dateExpr(depth - 1));
    case 13: return T(['(', ' + ', ')'], column(), C('num'));
    case 14: return T(['YEAR(', ')'], dateExpr(depth - 1));
    case 15: return T(['CAST(', ` AS ${P(['SIGNED', 'CHAR', 'DATE', 'DATETIME', 'DECIMAL(20,3)', 'TIME', 'DOUBLE'])})`], expr(depth - 1));
    default: return column(['s', 'y', 'bi', 'i', 'dc', 'db']);
  }
}
const OPS = [' = ', ' = ', ' <=> ', ' < ', ' > ', ' >= ', ' <= ', ' <> '];
function cond(depth) {
  const a = chance(0.7) ? dateExpr(depth) : expr(depth);
  const b = () => (chance(0.65) ? C() : expr(depth));
  switch (N(depth <= 0 ? 6 : 10)) {
    case 0: case 1: case 2: { const [x, y] = chance(0.75) ? [a, b()] : [b(), a]; return T(['', P(OPS), ''], x, y); }
    case 3: case 4: return T(['', chance(0.25) ? ' NOT BETWEEN ' : ' BETWEEN ', ' AND ', ''], a, b(), b());
    case 5: { const l = Array.from({ length: 1 + N(3) }, b); return T(['', chance(0.25) ? ' NOT IN (' : ' IN (', ...l.slice(1).map(() => ', '), ')'], a, ...l); }
    case 6: return T(['(', ', ', P([') = (', ') <=> (', ') < (', ') IN ((']), ', ', ')'], a, expr(depth - 1), b(), b());
    case 7: return T(['(', P([' AND ', ' OR ']), ')'], cond(depth - 1), cond(depth - 1));
    case 8: return T([P(['NOT (', '(']), ')'], cond(depth - 1));
    default: return T([P(['IFNULL(', 'NULLIF(']), ', ', ')'], cond(depth - 1), C('num'));
  }
}
const close = (parts) => { const t = parts.map((p) => (typeof p === 'string' ? p : '')).join(''); const n = (t.match(/\(/g) || []).length - (t.match(/\)/g) || []).length; return n > 0 ? [...parts, ')'.repeat(n)] : parts; };
const where = (d) => close(cond(d));
const both = (f) => (chance(0.5) ? 'ti' : 't');

function statement() {
  prefix = ''; names = COLS;
  const t = both(), d = N(4);
  switch (N(17)) {
    case 0: case 1: case 2: case 3: return { sql: T([`SELECT id FROM ${t} WHERE `, ''], where(d)) };
    case 4: return { sql: T([`SELECT id, `, ` AS c FROM ${t}`], where(d)) };
    case 5: return { sql: T([`SELECT id, `, ` AS c FROM ${t}`], expr(d)) };
    case 6: { // aliases in HAVING
      const e = [dateExpr(d), expr(d)]; names = ['a1', 'a2']; const h = where(N(3));
      return { sql: T([`SELECT id, `, ' AS a1, ', ` AS a2 FROM ${t} HAVING `, ''], ...e, h) };
    }
    case 7: { // in ORDER BY
      const e = dateExpr(d); names = ['a1']; const o = where(N(2)); names = COLS;
      return { sql: T([`SELECT id, `, ` AS a1 FROM ${t} ORDER BY `, ', id'], e, chance(0.5) ? o : ['a1']), ordered: true };
    }
    case 8: { const e = chance(0.5) ? where(d) : expr(d); return { sql: T([`SELECT `, ` AS g, COUNT(*), MIN(id) FROM ${t} GROUP BY g`], e) }; }
    case 9: case 10: { // derived tables, views and CTEs
      const e = [dateExpr(d), expr(d)]; const inner = T([`SELECT id, `, ' AS a1, ', ` AS a2 FROM ${t}`], ...e);
      names = ['a1', 'a2']; const h = where(N(3)); names = COLS;
      if (chance(0.4)) return { sql: T(['WITH q AS (', ') SELECT id FROM q WHERE ', ''], inner, h) };
      if (chance(0.4)) return { view: inner, sql: T(['SELECT id FROM vq WHERE ', ''], h) };
      return { sql: T(['SELECT id FROM (', ') q WHERE ', ''], inner, h) };
    }
    case 11: { prefix = 'x.'; const a = where(N(2)); const l = dateExpr(N(2)); prefix = 'y.'; const r = expr(N(2)); prefix = '';
      return { sql: T([`SELECT x.id, y.id FROM ${t} x ${P(['JOIN', 'LEFT JOIN'])} ti y ON `, P(OPS), ' AND ', ''], l, r, a) }; }
    case 12: { const e = dateExpr(d), f = dateExpr(1); names = ['w']; const h = where(1); names = COLS;
      return { sql: T([`SELECT id FROM (SELECT id, ${P(['MAX', 'FIRST_VALUE', 'MIN'])}(`, ') OVER (PARTITION BY i ORDER BY ', `, id) AS w FROM ${t}) q WHERE `, ''], e, f, h) }; }
    case 13: return { sql: T([`SELECT i, MAX(`, `) AS m FROM ${t} GROUP BY i HAVING m`, P(OPS), ''], dateExpr(d), [''], C()) };
    case 14: return { sql: T([`DELETE FROM ${t} WHERE `, ''], where(d)), check: `SELECT id FROM ${t}` };
    case 15: return { sql: T([`UPDATE ${t} SET s = 'hit' WHERE `, ''], where(d)), check: `SELECT id FROM ${t} WHERE s = 'hit'` };
    default: { const c = P(['s', 'dt', 'bi', 'db', 'dc', 'y', 'tm3']); return { sql: T([`UPDATE ${t} SET ${c} = `, ''], expr(d)), check: `SELECT id, ${c} FROM ${t}` }; }
  }
}
function render(parts, prepared) {
  const values = [];
  const sql = parts.map((p) => {
    if (typeof p === 'string') return p;
    if (prepared && chance(0.8)) { values.push(p.param); return '?'; }
    return p.sql;
  }).join('');
  return { sql, values };
}
const cfg = (port, user, password) => ({ host: '127.0.0.1', port, user, password, charset: 'utf8mb4_0900_ai_ci', dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
const norm = (v) => (v === null ? null : Buffer.isBuffer(v) ? v.toString() : typeof v === 'number' ? String(v) : String(v));
// MySQL keeps the types of the parameters of a statement that it runs again, so each is prepared anew.
async function once(c, options) {
  try { return await c.execute(options); } finally { c.unprepare(options); }
}
async function run(c, st, view) {
  try {
    if (view) await c.query('CREATE OR REPLACE VIEW vq AS ' + view);
    if (st.check) await c.query('START TRANSACTION');
    let [rows] = st.values.length ? await once(c, { sql: st.sql, values: st.values, rowsAsArray: true }) : await c.query({ sql: st.sql, rowsAsArray: true });
    if (st.check) [rows] = await c.query({ sql: st.check, rowsAsArray: true });
    if (!Array.isArray(rows)) throw Object.assign(new Error("no rows"), { errno: 1 });
    const out = rows.map((r) => JSON.stringify(r.map(norm)));
    return st.ordered ? out : out.sort();
  } catch (e) {
    if (!e.errno || e.fatal) throw new Error(`${st.sql}: ${e.message}`);
    return `E${e.errno}`;
  } finally { if (st.check) await c.query('ROLLBACK').catch(() => {}); if (st.values.length) c.unprepare({ sql: st.sql }); }
}
// The same values, whatever the number of their decimals. Only the last digits of a DOUBLE may differ.
const number = (v) => { const t = v.includes('.') && !/e/i.test(v) ? v.replace(/\.?0+$/, '') : v; return /e/i.test(t) || (Math.abs(+t) < 1e13 && t.includes('.') && t.replace(/\D/g, '').length >= 16) ? String(+(+t).toPrecision(15)) : t; };
const time = (v) => v.replace(/^((?:\d+-\d+-\d+ )?-?\d+:\d+:\d+)\.(\d*?)0*$/, (m, a, b) => (b ? `${a}.${b}` : a));
const plain = (r) => (r[0] === 'E' ? r : JSON.stringify(JSON.parse(r).map((x) => JSON.stringify(JSON.parse(x).map((v) => (typeof v !== 'string' ? v : /^-?\d+(\.\d*)?(e[+-]?\d+)?$/i.test(v) ? number(v) : time(v)))))));
const day = (r) => r.replace(/"(\d{8})000000\\"/g, '"$1\\"');
const onTable = (sql, t) => sql && sql.replace(/\b(FROM|UPDATE|JOIN) ti?\b/g, `$1 ${t}`);
(async () => {
  const db = `datefuzz_${PORT}_${FIRST}`;
  const servers = [cfg(+(process.env.MYSQL_PORT || 33984), 'root', ''), cfg(PORT, 'app', 'auditpass')];
  if (OLD) servers.push(cfg(OLD, 'app', 'auditpass'));
  const conns = [];
  for (const s of servers) conns.push(await mysql.createConnection(s));
  const out = fs.createWriteStream(OUT), stats = {};
  let done = 0;
  const load = async () => {
    const rows = Array.from({ length: 24 }, (_, k) => row(k + 1)).join(',');
    for (const c of conns) {
      for (const q of [`DROP DATABASE IF EXISTS ${db}`, `CREATE DATABASE ${db}`, `USE ${db}`, "SET time_zone = '+00:00', sql_mode = 'STRICT_TRANS_TABLES'", DDL('t', ''), DDL('ti', KEYS), `INSERT INTO t VALUES ${rows}`, 'INSERT INTO ti SELECT * FROM t']) await c.query(q).catch((e) => { throw new Error(q.slice(0, 200) + ' ' + e.message); });
    }
    return rows;
  };
  let rows;
  for (let k = 0; k < COUNT; k++) {
    if (k % 400 === 0) rows = await load();
    let g, st;
    do {
      g = statement();
      const prepared = (chance(0.45) || PREPARED) && !PLAIN;
      st = { ...render(g.sql, prepared), check: g.check, ordered: g.ordered };
    } while (PREPARED && !st.values.length);
    const view = g.view && render(g.view, false).sql;
    const got = (await Promise.all(conns.map((c) => run(c, st, view)))).map((r) => (typeof r === 'string' ? r : JSON.stringify(r)));
    done++;
    if (got[1] === got[0] && (!OLD || got[2] === got[0])) continue;
    const isError = (r) => r[0] === 'E';
    let known = '';
    if (got[1] !== got[0]) {
      // Texts that are stored have to be the same.
      if (plain(got[1]) === plain(got[0]) && !/ SET s = /.test(st.sql)) known = 'format';
      else if (/^UPDATE \S+ SET bi = \+*d$/.test(st.sql) && got[1] === day(got[0])) known = 'day stored';
      else for (const t of ['t', 'ti']) {
        const r = await run(conns[0], { ...st, sql: onTable(st.sql, t), check: onTable(st.check, t) }, onTable(view, t));
        if ((typeof r === 'string' ? r : JSON.stringify(r)) === got[1]) known = 'MySQL differs';
      }
    }
    const added = OLD && got[2] === got[0];
    const kind = known ? (added ? 'ADDED ' : '') + known : got[1] === got[0] ? 'fixed' : (added ? 'ADDED' : OLD && got[2] !== got[1] ? 'changed' : 'older')
      + (isError(got[0]) && isError(got[1]) ? ' errno' : isError(got[0]) ? ' only MySQL fails' : isError(got[1]) ? ' only RustSQL fails' : '');
    stats[kind] = (stats[kind] || 0) + 1;
    out.write(JSON.stringify({ kind, sql: st.sql, values: st.values, view, check: st.check, my: got[0], rs: got[1], old: got[2], rows, k }) + '\n');
  }
  for (const c of conns) { await c.query(`DROP DATABASE ${db}`); await c.end(); }
  out.end();
  console.log(JSON.stringify({ seed: FIRST, statements: done, ...stats }));
})().catch((e) => { console.error(e); process.exit(1); });
