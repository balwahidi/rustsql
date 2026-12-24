// Differential fuzz of numeric expressions: RustSQL (port argv[2]) against MySQL 8.4.9 (33984).
// usage: node numfuzz.cjs PORT [SEED] [COUNT]
'use strict';
const mysql = require('mysql2/promise');
const fs = require('fs');

const port = Number(process.argv[2] || 34210);
let seed = Number(process.argv[3] || 1);
const COUNT = Number(process.argv[4] || 20000);
// Leave out IF, CASE and COALESCE, which keep the chosen branch's type here.
const NOBRANCH = process.argv[5] === 'nobranch';
function R() {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const rnd = (n) => Math.floor(R() * n);
const pick = (a) => a[rnd(a.length)];
const digits = (n) => {
  let s = String(1 + rnd(9));
  while (s.length < n) s += rnd(10);
  return s;
};

function intLit() {
  const k = rnd(10);
  if (k < 4) return String(rnd(11));
  if (k < 6) return String(rnd(100000));
  if (k < 7) return digits(1 + rnd(12));
  if (k < 8) return digits(15 + rnd(4));
  return pick(['2147483647', '4294967296', '9007199254740993', '9223372036854775807',
    '9223372036854775808', '18446744073709551615', '18446744073709551614', '1000000000000']);
}
function decLit() {
  const k = rnd(10);
  const ip = k < 3 ? '0' : digits(1 + rnd(k < 8 ? 4 : 12));
  const fp = () => {
    let s = '';
    const n = rnd(12) === 0 ? 10 + rnd(20) : 1 + rnd(6);
    while (s.length < n) s += rnd(10);
    return s;
  };
  return `${ip}.${fp()}`;
}
function dblLit() {
  const k = rnd(10);
  if (k < 2) {
    // any finite double, by its bits
    const buf = new DataView(new ArrayBuffer(8));
    buf.setUint32(0, rnd(4294967296));
    buf.setUint32(4, rnd(4294967296));
    const v = Math.abs(buf.getFloat64(0));
    if (Number.isFinite(v)) return v.toExponential();
  }
  if (k < 4) return `${digits(1 + rnd(3))}e${rnd(4)}`;
  const m = digits(1 + rnd(k < 7 ? 4 : 17));
  const p = rnd(m.length);
  const mant = p === 0 ? m : `${m.slice(0, p)}.${m.slice(p)}`;
  const e = k < 8 ? rnd(12) - 6 : rnd(61) - 30;
  return `${mant}e${e}`;
}
function literal(kinds) {
  const k = pick(kinds);
  const v = k === 'i' ? intLit() : k === 'd' ? decLit() : dblLit();
  return rnd(5) === 0 ? `-${v}` : v;
}
// Every IF/CASE/COALESCE generated, inner ones first, with its condition and result branches.
const branches = [];
function branch(text, cond, yes, no) {
  branches.push({ text, cond, yes, no });
  return text;
}
function expr(depth, kinds) {
  if (depth <= 0 || R() < 0.25) return literal(kinds);
  const a = () => expr(depth - 1, kinds);
  const k = rnd(20);
  if (k < 9) return `${a()} ${pick(['+', '-', '*', '/', '/', '%'])} ${a()}`;
  if (k < 11) return `(${a()})`;
  if (k === 11) return `-(${a()})`;
  if (k === 12) return `round(${a()}, ${rnd(14) - 3})`;
  if (k === 13) return `${pick(['floor', 'ceil', 'abs'])}(${a()})`;
  if (k === 14) { const x = a(); return branch(`coalesce(null, ${x})`, '1', x, x); }
  if ((k === 14 || k === 15 || k === 16) && NOBRANCH) return `(${a()})`;
  if (k === 15) {
    const [c, d, x, y] = [a(), a(), a(), a()];
    return branch(`if(${c} > ${d}, ${x}, ${y})`, `${c} > ${d}`, x, y);
  }
  if (k === 16) {
    const [c, x, y] = [a(), a(), a()];
    return branch(`case when ${c} then ${x} else ${y} end`, c, x, y);
  }
  if (k === 17) return `mod(${a()}, ${a()})`;
  return `(${a()}) ${pick(['+', '-', '*', '/'])} (${a()})`;
}
function top() {
  const kinds = pick([['i'], ['d'], ['i', 'd'], ['i', 'd'], ['e'], ['i', 'd', 'e']]);
  const e = expr(1 + rnd(3), kinds);
  const k = rnd(20);
  if (k < 7) return e;
  if (k === 7) return `(${e}) * 1000000000000`;
  if (k < 10) return `(${e}) ${pick(['=', '<', '>', '<=', '>=', '<>'])} (${expr(2, kinds)})`;
  if (k === 10) return `concat(${e})`;
  if (k === 11) return `cast(${e} as char)`;
  if (k === 12) return `cast(${e} as signed)`;
  if (k === 13) { const s = rnd(19); return `cast(${e} as decimal(${s + 1 + rnd(38 - s)}, ${s}))`; }
  if (k === 14) return `cast(${e} as double)`;
  if (k === 15) return `(${e}) = (${e})`;
  if (k === 16) return `${literal(['e'])}`;
  if (k === 17) return `concat(${literal(['e'])})`;
  if (k === 18) return `(${literal(['i'])} / ${literal(['i', 'd'])}) * ${literal(['i', 'd'])}`;
  return `length(${e})`;
}

// ---- aggregates over a shared table
const COLS = 'id, g, i, b, u, d, w, f, r';
const DDL = 'create table nt (id int primary key, g int, i int, b bigint, u bigint unsigned, ' +
  'd decimal(12,4), w decimal(30,10), f float, r double, key(g))';
function row(id) {
  const n = (f) => (rnd(12) === 0 ? 'null' : f());
  const sign = () => (rnd(3) === 0 ? '-' : '');
  return `(${id}, ${rnd(6)}, ${n(() => sign() + rnd(1000000))}, ${n(() => sign() + digits(1 + rnd(18)))}, ` +
    `${n(() => (rnd(3) === 0 ? '18446744073709551615' : digits(1 + rnd(19))))}, ` +
    `${n(() => `${sign()}${digits(1 + rnd(7))}.${rnd(10000)}`)}, ` +
    `${n(() => `${sign()}${digits(1 + rnd(16))}.${digits(1 + rnd(10))}`)}, ` +
    `${n(() => `${sign()}${digits(1 + rnd(8))}e${rnd(9) - 4}`)}, ` +
    `${n(() => `${sign()}${digits(1 + rnd(17))}e${rnd(21) - 10}`)})`;
}
function colExpr() {
  const c = () => pick(['i', 'b', 'u', 'd', 'w', 'f', 'r', 'i', 'd']);
  const k = rnd(10);
  if (k < 5) return c();
  if (k === 5) return `${pick(['i', 'd'])} / ${pick(['i', 'd'])}`;
  if (k === 6) return `${c()} ${pick(['+', '-'])} ${pick(['i', 'd', '1', '0.5', '1e0'])}`;
  if (k === 7) return `${pick(['i', 'd'])} * ${pick(['i', 'd', '3', '0.001', 'f'])}`;
  if (k === 8) return `${c()} % ${pick(['7', '2.5', 'i'])}`;
  return `${c()} / ${pick(['3', '7', '0.3'])}`;
}
function aggQuery() {
  const fn = () => pick(['sum', 'avg', 'avg', 'sum', 'min', 'max', 'count']);
  const items = [];
  for (let n = 1 + rnd(3); n > 0; n--) {
    let a = `${fn()}(${rnd(8) === 0 ? 'distinct ' : ''}${colExpr()})`;
    const k = rnd(8);
    if (k === 0) a = `${a} * 1000000`;
    if (k === 1) a = `round(${a}, ${rnd(8)})`;
    if (k === 2) a = `concat(${a})`;
    if (k === 3) a = `${a} / ${pick(['3', 'count(*)', '7.0'])}`;
    items.push(a);
  }
  const where = rnd(3) === 0 ? ` where id % ${2 + rnd(5)} = 0` : ` where id < ${5 + rnd(120)}`;
  const k = rnd(5);
  if (k < 2) return `select ${items.join(', ')} from nt${where}`;
  if (k < 4) {
    const having = rnd(3) === 0 ? ` having ${pick(['sum', 'avg', 'max'])}(${pick(['i', 'd'])}) > ${rnd(1000)}` : '';
    return `select g, ${items.join(', ')} from nt${where} group by g${having} order by g`;
  }
  const over = pick(['()', '(partition by g)', '(partition by g order by id)',
    '(order by id rows between 3 preceding and current row)']);
  return `select id, ${pick(['sum', 'avg', 'min', 'max'])}(${colExpr()}) over ${over} from nt where id < ${5 + rnd(60)} order by id`;
}

const raw = (field) => {
  const b = field.string('latin1');
  return b === null ? 'NULL' : b;
};
async function run(conn, sql) {
  try {
    const [rows, fields] = await conn.query({ sql, rowsAsArray: true, typeCast: raw });
    if (!Array.isArray(rows)) return { ok: 'exec' };
    return {
      ok: rows.map((r) => r.join('|')).join('\n'),
      type: fields.map((f) => `${f.columnType}`).join(','),
    };
  } catch (e) {
    if (e.fatal) throw e;
    return { err: e.errno, msg: e.message };
  }
}

// Differences that are limits of RustSQL outside this change, by what both sides answered.
const fields = (o) => String(o.ok).split(/[|\n]/);
// Grouped results: each value is MySQL's from one of its two grouping plans.
function matchesEither(r, m, big) {
  if (r.ok === undefined || m.ok === undefined || big.ok === undefined) return false;
  const [x, y, z] = [fields(r), fields(m), fields(big)];
  return x.length === y.length && x.every((v, i) => v === y[i] || v === z[i] || closeNumbers(v, z[i], 1e-12));
}
function closeNumbers(a, b, tolerance) {
  if (a === b) return true;
  const [x, y] = [Number(a), Number(b)];
  return Number.isFinite(x) && Number.isFinite(y) &&
    Math.abs(x - y) <= tolerance * Math.max(Math.abs(x), Math.abs(y));
}
function closeFloats(m, r, tolerance = 1e-9) {
  if (m.ok === undefined || r.ok === undefined) return false;
  const [x, y] = [fields(m), fields(r)];
  const types = m.type.split(',');
  // Only a DOUBLE (type 5) may differ in its last digits.
  return x.length === y.length &&
    x.every((v, i) => v === y[i] || (['5', '253'].includes(types[i % types.length]) && closeNumbers(v, y[i], tolerance)));
}
function family(sql, m, r) {
  if (r.err === 1105 || r.err === 1235) return 'unsupported';
  // 38 digits is the limit of the i128 behind DecimalVal; MySQL has 65.
  const big = (s) => /\d{37,}/.test((s || '').replace(/[.\-]/g, ''));
  if (r.err && m.ok !== undefined) {
    if (big(m.ok) || /DECIMAL|Decimal/.test(r.msg)) return 'decimal beyond 38 digits';
    if (/cast\(/.test(sql) && (r.err === 1264 || r.err === 1690)) return 'cast out of range: MySQL clips with a warning';
  }
  // Both fail: here an earlier step already needed more than 38 digits.
  if (m.err !== undefined && /Decimal arithmetic overflow/.test(r.msg || '')) return 'decimal beyond 38 digits';
  if (m.err === 1690 && /DECIMAL UNSIGNED/.test(m.msg)) return 'MySQL types a difference of unsigned decimals as unsigned';
  if (m.err === 1690 && r.err === 1264 && /cast\(/.test(sql)) return 'cast out of range: other errno';
  if (m.ok !== undefined && r.ok !== undefined) {
    // MySQL keeps the sign of a DOUBLE zero; here -0.0 is normalized to 0.0.
    if (m.ok.replace(/(^|[|\n])-0(?=$|[|\n])/g, '$10') === r.ok) return 'negative zero';
  }
  if (m.ok !== undefined && r.ok !== undefined && big(m.ok)) return 'decimal beyond 38 digits';
  return null;
}

const agree = (m, r) => (m.err !== undefined ? r.err === m.err : r.ok === m.ok);

// Whether a condition differs only because of the type of a branch inside it.
async function conditionTyped(my, rs, sql) {
  for (const { cond } of branches) {
    if (!sql.includes(cond) || !branches.some((x) => cond.includes(x.text))) continue;
    const [x, y] = [await run(my, `select ${cond}`), await run(rs, `select ${cond}`)];
    if (!agree(x, y) && agree(await run(my, `select ${await chosen(my, cond)}`), y)) return true;
  }
  return false;
}

// The same expression with each IF/CASE/COALESCE replaced by the branch MySQL takes.
async function chosen(conn, sql) {
  for (let i = branches.length - 1; i >= 0; i--) {
    const { text, cond, yes, no } = branches[i];
    while (sql.includes(text)) {
      const r = await run(conn, `select case when ${cond} then 1 else 0 end`);
      sql = sql.replace(text, () => `(${r.ok === '1' ? yes : no})`);
    }
  }
  return sql;
}

(async () => {
  const my = await mysql.createConnection({ host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' });
  const rs = await mysql.createConnection({ host: '127.0.0.1', port, user: 'app', password: 'auditpass', database: 'app_db' });
  await my.query('create database if not exists numbers_fuzz');
  await my.query('use numbers_fuzz');
  for (const c of [my, rs]) await c.query('drop table if exists nt');
  for (const c of [my, rs]) await c.query(DDL);
  for (let id = 0; id < 120; id++) {
    const sql = `insert into nt (${COLS}) values ${row(id)}`;
    const a = await run(my, sql);
    const b = await run(rs, sql);
    if (!!a.err !== !!b.err) console.log('insert differs', sql, a, b);
  }
  const stats = { total: 0, same: 0, bothError: 0, typeOnly: 0 };
  const families = {};
  const bad = [];
  const types = [];
  for (let n = 0; n < COUNT; n++) {
    branches.length = 0;
    const sql = n % 5 === 4 ? aggQuery() : `select ${top()}`;
    const [a, b] = [await run(my, sql), await run(rs, sql)];
    stats.total++;
    let same;
    if (a.err !== undefined) same = b.err === a.err;
    else same = b.ok === a.ok;
    if (same) {
      if (a.err !== undefined) stats.bothError++;
      else {
        stats.same++;
        if (a.type !== b.type) { stats.typeOnly++; types.push({ sql, my: a.type, rs: b.type }); }
      }
      continue;
    }
    let f = family(sql, a, b);
    if (!f && / group by /.test(sql) && sql.includes('/')) {
      // Sorted grouping keeps the digits MySQL's temporary table rounds away row by row.
      const big = await run(my, sql.replace('select ', 'select sql_big_result '));
      if (matchesEither(b, a, big)) f = 'MySQL temporary-table GROUP BY rounds quotients';
    }
    if (!f && /^select [gi]/.test(sql) && / from nt /.test(sql) && closeFloats(a, b))
      f = 'DOUBLE addition order (differs between MySQL plans too)';
    if (!f && /(min|max)\((distinct )?f\)/.test(sql) && /concat/.test(sql) && a.ok !== undefined && b.ok !== undefined &&
      fields(a).every((v, i) => v === fields(b)[i] || Number(Number(v).toPrecision(6)) === Number(fields(b)[i])))
      f = 'MySQL prints MIN/MAX(FLOAT) inside CONCAT with DOUBLE digits';
    if (!f && /^select length\(/.test(sql)) {
      const inner = await run(my, sql.replace(/^select length\(/, 'select (').trim());
      if (inner.ok === '-0') f = 'negative zero';
      else if ((inner.ok || '').replace(/[.\-]/g, '').length > 38) f = 'decimal beyond 38 digits';
    }
    if (!f && b.err === 1690 && a.ok !== undefined && /- -|-\(/.test(sql)) f = 'MySQL negates a negative constant into a DECIMAL';
    if (!f && b.err === 1690 && a.ok === 'NULL') f = 'MySQL does not evaluate the right side after a NULL';
    // Proven by agreeing with MySQL once the other branches, and so their types, are gone.
    if (!f && branches.some((x) => sql.includes(x.text))) {
      const reduced = await chosen(my, sql);
      const m2 = await run(my, reduced);
      if (agree(m2, b) || (reduced !== sql && family(reduced, m2, b)) || await conditionTyped(my, rs, sql))
        f = 'IF/CASE/COALESCE: branch type and scale';
    }
    // MySQL picks DECIMAL or BIGINT for FLOOR/CEIL from the argument's declared width.
    if (!f && b.err === 1690 && a.ok !== undefined && /(floor|ceil)\(/.test(sql)) f = 'MySQL types FLOOR/CEIL of a wide DECIMAL as DECIMAL';
    // Chains of divisions need more than the 36 fraction digits kept here (MySQL keeps 81).
    if (!f && (sql.match(/\//g) || []).length >= 3 && a.ok !== undefined && b.ok !== undefined &&
      closeNumbers(a.ok, b.ok, 1e-12))
      f = 'an intermediate result beyond 38 digits';
    // x / 2147483647 can be below the internal digits. MySQL's zero then has no fraction digits
    // for later steps; here it keeps the ones it shows.
    if (!f && /\/ \(?-?\d{10,}/.test(sql) && a.ok !== undefined && b.ok !== undefined)
      f = 'a quotient that truncates to zero keeps its shown scale here';
    if (!f && /^select length\(/.test(sql) && /[\d.]{30,}/.test(sql)) f = 'an intermediate result beyond 38 digits';
    // A literal with 18 or more digits sends some step past the 38 digits of an i128.
    if (!f && /\d{9,}\.\d{9,}|\.\d{18,}|\d{19}/.test(sql) && a.ok !== undefined && b.ok !== undefined &&
      Math.abs(Number(a.ok) - Number(b.ok)) <= 1e-9 * Math.abs(Number(a.ok)))
      f = 'an intermediate result beyond 38 digits';
    if (f) families[f] = (families[f] || 0) + 1;
    else bad.push({ sql, my: a.err !== undefined ? `ERR ${a.err} ${a.msg}` : a.ok,
      rs: b.err !== undefined ? `ERR ${b.err} ${b.msg}` : b.ok });
  }
  console.log(JSON.stringify({ ...stats, mismatches: bad.length, families }));
  fs.writeFileSync(`${__dirname}/fuzz_bad.json`, JSON.stringify(bad, null, 1));
  fs.writeFileSync(`${__dirname}/fuzz_types.json`, JSON.stringify(types, null, 1));
  bad.sort((x, y) => x.sql.length - y.sql.length);
  for (const b of bad.slice(0, 25)) console.log(`${b.sql}\n   my ${String(b.my).slice(0, 150)}\n   rs ${String(b.rs).slice(0, 150)}`);
  await my.end();
  await rs.end();
})();
