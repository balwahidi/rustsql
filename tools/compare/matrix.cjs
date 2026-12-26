#!/usr/bin/env node
'use strict';

// Evaluates operators over every combination of operand types in MySQL and RustSQL and counts the
// combinations that differ. Each combination is read from the same rows as a select list value, as
// a condition, and through a derived table, so that the ways of running a query are compared too.
//
//   node matrix.cjs --port 34105 [--only between,in,...] [--show 5] [--operands i,s,d]

const mysql = require('mysql2/promise');

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : fallback;
}

const port = Number(arg('--port'));
const mysqlPort = Number(arg('--mysql-port', 33984));
const show = Number(arg('--show', 3));
const only = arg('--only') ? arg('--only').split(',') : null;
const db = `matrix_${port}_${process.pid}`;

const SETUP = [
  `DROP DATABASE IF EXISTS ${db}`,
  `CREATE DATABASE ${db} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci`,
  `USE ${db}`,
  "SET time_zone = '+00:00'",
  `CREATE TABLE t (id INT PRIMARY KEY, i INT, u BIGINT UNSIGNED, c DECIMAL(10,2), f DOUBLE,
     s VARCHAR(20), d DATE, h DATETIME, tm TIME, y YEAR, en ENUM('z','5','b'), st SET('5','a','b'),
     vb VARBINARY(12), bt BIT(12))`,
  `INSERT INTO t VALUES
     (1, 5, 5, 5.00, 5.5, '5', '2024-01-01', '2024-01-01 00:00:00', '00:00:05', 2005, '5', '5', '5', 5),
     (2, 20240101, 20240101, 2024.00, 20240101, '2024-01-01', '2024-01-01', '2024-01-01 12:30:00',
        '12:30:00', 2024, 'z', 'a', '2024-01-01', 2024),
     (3, -1, 0, -1.50, 0, 'b', '1999-12-31', '1999-12-31 23:59:59', '-01:00:00', 1999, 'b', 'b', 'b', 0),
     (4, 123000, 18446744073709551615, 0.00, -2.5, '12:30:00', '2024-02-29', '2024-02-29 00:00:00',
        '00:00:00', 2000, 'z', '', '', 1),
     (5, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
     (6, 0, 1, 1.00, 1, '', '2005-05-05', '2005-05-05 05:05:05', '05:05:05', 1970, '5', '5,a', '12abc', 53)`,
];

const COLUMNS = ['i', 'u', 'c', 'f', 's', 'd', 'h', 'tm', 'y', 'en', 'st', 'vb', 'bt'];
const CONSTANTS = ['NULL', '5', '1.5', "'5'", "'b'", "'2024-01-01'", '0x35', '20240101'];
const chosen = arg('--operands') ? arg('--operands').split(',') : null;
const ALL = chosen || [...COLUMNS, ...CONSTANTS];
const FEW = chosen || ['i', 'c', 'f', 's', 'd', 'h', 'tm', 'y', 'en', 'vb', 'bt', 'NULL', '5', "'5'", "'2024-01-01'"];

function* pairs(list) {
  for (const a of list) for (const b of list) yield [a, b];
}
function* triples(list) {
  for (const a of list) for (const b of list) for (const c of list) yield [a, b, c];
}

/// name: [operands, expression, whether the value is a condition]
const FORMS = {
  compare: [() => pairs(ALL), (a, b) => ['=', '<', '>=', '<=>'].map((op) => `${a} ${op} ${b}`), true],
  arith: [() => pairs(ALL), (a, b) => ['+', '*', '/', 'DIV', '%'].map((op) => `${a} ${op} ${b}`), false],
  bits: [() => pairs(ALL.filter((v) => v !== 'vb')), (a, b) => [`${a} | ${b}`, `${a} & ${b}`], false],
  unary: [() => ALL.map((a) => [a]), (a) => [`-${a === '-1' ? 1 : a}`, `+${a}`, `${a} IS TRUE`, `NOT ${a}`, `IF(${a}, 1, 0)`,
    `${a} AND 1`, `${a} OR 0`, `CASE WHEN ${a} THEN 1 ELSE 0 END`, `ABS(${a})`, `ROUND(${a})`, `CONCAT(${a})`, `LENGTH(${a})`, `UPPER(${a})`], false],
  cast: [() => ALL.map((a) => [a]), (a) => ['SIGNED', 'UNSIGNED', 'DECIMAL(20,3)', 'DOUBLE', 'FLOAT', 'CHAR', 'CHAR(3)', 'BINARY', 'DATE', 'DATETIME', 'TIME', 'YEAR']
    .map((t) => `CAST(${a} AS ${t})`), false],
  truth: [() => ALL.map((a) => [a]), (a) => [`${a}`, `NOT ${a}`, `(${a} OR ${a})`, `(${a} AND id)`, `${a} IS FALSE`], true],
  between: [() => triples(ALL), (a, b, c) => [`${a} BETWEEN ${b} AND ${c}`, `${a} NOT BETWEEN ${b} AND ${c}`], true],
  in: [() => triples(ALL), (a, b, c) => [`${a} IN (${b}, ${c})`, `${a} NOT IN (${b}, ${c})`], true],
  in1: [() => pairs(ALL), (a, b) => [`${a} IN (${b})`, `${a} NOT IN (${b})`], true],
  like: [() => pairs(ALL), (a, b) => [`${a} LIKE ${b}`, `${a} NOT LIKE ${b}`], true],
  case: [() => triples(FEW), (a, b, c) => [`CASE ${a} WHEN ${b} THEN 1 WHEN ${c} THEN 2 ELSE 0 END`], false],
  nullif: [() => pairs(ALL), (a, b) => [`NULLIF(${a}, ${b})`], false],
  pick: [() => pairs(ALL), (a, b) => [`COALESCE(${a}, ${b})`, `IFNULL(${a}, ${b})`, `IF(id < 4, ${a}, ${b})`, `CASE WHEN id < 4 THEN ${a} ELSE ${b} END`, `GREATEST(${a}, ${b})`, `LEAST(${a}, ${b})`], false],
  pickplus: [() => pairs(ALL), (a, b) => [`COALESCE(${a}, ${b}) + 0`, `IFNULL(${a}, ${b}) + 0`, `IF(id < 4, ${a}, ${b}) + 0`, `CASE WHEN id < 4 THEN ${a} ELSE ${b} END + 0`], false],
  picktruth: [() => pairs(ALL), (a, b) => [`COALESCE(${a}, ${b})`, `IF(id < 4, ${a}, ${b})`, `CASE WHEN id < 4 THEN ${a} ELSE ${b} END`], true],
  pickcmp: [() => triples(FEW), (a, b, c) => [`COALESCE(${a}, ${b}) = ${c}`, `IF(id < 4, ${a}, ${b}) < ${c}`, `CASE WHEN id < 4 THEN ${a} ELSE ${b} END = ${c}`], true],
  insub: [() => pairs(ALL), (a, b) => [`${a} IN (SELECT ${b} FROM t w)`, `${a} NOT IN (SELECT ${b} FROM t w WHERE w.id <> 5)`, `${a} = ANY (SELECT ${b} FROM t w WHERE w.id < 4)`, `${a} >= ALL (SELECT ${b} FROM t w WHERE w.id < 4)`].map((q) => q.replace(/SELECT (\w+) FROM/, (m, x) => (COLUMNS.includes(x) ? `SELECT w.${x} FROM` : m))), true],
  scalar: [() => pairs(ALL), (a, b) => [`${a} = (SELECT MAX(w.${b}) FROM t w)`, `${a} < (SELECT w.${b} FROM t w WHERE w.id = 2)`, `${a} >= (SELECT w.${b} FROM t w WHERE w.id = t.id)`].filter(() => COLUMNS.includes(b)), true],
  join: [() => pairs(COLUMNS), (a, b) => [`${a} = ${b}`], 'join'],
};

function text(v) {
  if (v === null || v === undefined) return 'NULL';
  if (Buffer.isBuffer(v)) return `x${v.toString('hex')}`;
  return String(v);
}

/// The same number written with another scale is no difference here.
function same(a, b) {
  if (a === b) return true;
  if (a === null || b === null || a === undefined || b === undefined) return false;
  if (Buffer.isBuffer(a) && Buffer.isBuffer(b)) return a.equals(b);
  const [x, y] = [text(a), text(b)];
  if (x === y) return true;
  const number = /^-?\d+(\.\d*)?(e[+-]?\d+)?$/i;
  if (!number.test(x) || !number.test(y)) return false;
  const [m, n] = [Number(x), Number(y)];
  return m === n || Math.abs(m - n) <= Math.abs(m) * 1e-12;
}

async function run(conn, sql) {
  try {
    const [rows] = await conn.query({ sql, rowsAsArray: true });
    return { rows };
  } catch (e) {
    if (e.fatal) throw e;
    return { error: e.errno };
  }
}

async function main() {
  const servers = [];
  for (const server of [
    { port: mysqlPort, user: 'root', password: process.env.MYSQL_PASSWORD || '' },
    { port, user: 'app', password: 'auditpass' },
  ]) {
    const conn = await mysql.createConnection({
      host: '127.0.0.1', ...server, supportBigNumbers: true, bigNumberStrings: true, dateStrings: true,
    });
    for (const sql of SETUP) await conn.query(sql);
    servers.push(conn);
  }
  const [M, R] = servers;
  await M.query("SET SESSION optimizer_switch = 'semijoin=off'");
  let total = 0;
  let wrong = 0;
  for (const [name, [operands, forms, condition]] of Object.entries(FORMS)) {
    if (only && !only.includes(name)) continue;
    const groups = new Map();
    let count = 0;
    const note = (kind, expr, detail) => {
      const list = groups.get(kind) || [];
      list.push([expr, detail]);
      groups.set(kind, list);
    };
    const exprs = [];
    for (const o of operands()) exprs.push(...forms(...o));
    for (let at = 0; at < exprs.length; at += 1) {
      const expr = exprs[at];
      count += 1;
      if (condition === 'join') {
        const [l, r] = expr.split(' = ');
        const sql = (hint) => `SELECT x.id a, w.id b FROM t x JOIN t w ON x.${l} = w.${r} ORDER BY 1, 2 ${hint}`;
        const [m, k] = [await run(M, sql('')), await run(R, sql(''))];
        if (m.error || k.error) {
          if (m.error !== k.error) note(`ERR M ${m.error || '-'} R ${k.error || '-'}`, expr, '');
        } else if (JSON.stringify(m.rows) !== JSON.stringify(k.rows)) {
          note('JOIN', expr, `M ${JSON.stringify(m.rows)} R ${JSON.stringify(k.rows)}`);
        }
        continue;
      }
      const select = `SELECT ${expr} FROM t ORDER BY id`;
      const [m, r] = [await run(M, select), await run(R, select)];
      let bad = false;
      if (m.error || r.error) {
        if (m.error !== r.error) {
          note(`ERR M ${m.error || '-'} R ${r.error || '-'}`, expr, '');
          bad = true;
        }
      } else {
        const differs = m.rows.map((row, i) => (same(row[0], r.rows[i] && r.rows[i][0]) ? null : i)).filter((i) => i !== null);
        if (differs.length) {
          bad = true;
          note('VALUE', expr, differs.map((i) => `#${i + 1} M ${text(m.rows[i][0])} R ${text(r.rows[i][0])}`).join('; '));
        }
      }
      if (condition === true && !m.error && !r.error) {
        // The rows a condition selects follow from its values, on either server.
        const where = `SELECT id FROM t WHERE ${expr} ORDER BY id`;
        const [mw, rw] = [await run(M, where), await run(R, where)];
        if (mw.error || rw.error) {
          if (mw.error !== rw.error) note(`WHERE ERR M ${mw.error || '-'} R ${rw.error || '-'}`, expr, '');
        } else {
          const [a, b] = [mw.rows.join(), rw.rows.join()];
          if (a !== b && !bad) note('WHERE', expr, `M ${a} R ${b}`);
          const own = r.rows.map((row, i) => (row[0] !== null && Number(row[0]) !== 0 ? i + 1 : 0)).filter(Boolean).join();
          if (name !== 'truth' && name !== 'picktruth' && own !== b && a === b) note('OWN VALUE NOT WHERE', expr, `value ${own} where ${b}`);
        }
      }
    }
    let bad = 0;
    for (const list of groups.values()) bad += list.length;
    total += count;
    wrong += bad;
    console.log(`== ${name}: ${count} expressions, ${bad} differ`);
    for (const [kind, list] of [...groups].sort((a, b) => b[1].length - a[1].length)) {
      console.log(`  ${kind}: ${list.length}`);
      for (const [expr, detail] of list.slice(0, show)) console.log(`      ${expr}   ${detail.slice(0, 220)}`);
    }
  }
  console.log(`${total} expressions, ${wrong} differences`);
  await M.query(`DROP DATABASE ${db}`);
  await R.query(`DROP DATABASE ${db}`);
  for (const conn of servers) await conn.end();
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
