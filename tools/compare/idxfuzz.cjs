// Index-path differential fuzzer: MySQL vs RustSQL(noidx) vs RustSQL(idx) vs RustSQL(idx+ANALYZE)
// node idxfuzz.cjs --port 34130 --seed 1 --rounds 10 --queries 200
const { sqlLit, exec, compare, connect, MY, RS } = require('./fuzz.cjs');
const fs = require('fs');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const SEED = +opt('--seed', 1), ROUNDS = +opt('--rounds', 5), NQ = +opt('--queries', 200);
let S = SEED >>> 0;
const rnd = () => { S = (S + 0x6D2B79F5) >>> 0; let t = S; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const chance = (p) => rnd() < p;

const out = fs.createWriteStream(__dirname + `/idx_${opt('--port')}_${SEED}.jsonl`);
const COLS = {
  a: ['INT', () => pick([-2147483648, -100, -3, -1, 0, 1, 2, 3, 5, 100, 2147483647, ri(20) - 10])],
  u: ['BIGINT UNSIGNED', () => pick(['0', '1', '2', '255', '256', '9223372036854775808', '18446744073709551615', String(ri(30))])],
  s: ['VARCHAR(12)', () => pick(['', 'a', 'A', 'ab', 'abc', 'abd', 'b', 'B', 'ba', 'z', 'é', 'e', 'E', 'aa', 'a%', 'a_b', 'ab1'])],
  m: ['DECIMAL(10,3)', () => pick(['-100.000', '-1.500', '-1.000', '0.000', '0.001', '1.000', '1.500', '2.000', '10.000', String(ri(10) - 5)])],
  d: ['DATE', () => pick(['1000-01-01', '1969-12-31', '1970-01-01', '2024-01-01', '2024-02-29', '9999-12-31'])],
  t: ['DATETIME', () => pick(['1970-01-01 00:00:00', '2024-01-01 00:00:00', '2024-01-01 12:30:00', '2024-02-29 23:59:59', '1969-12-31 23:59:59'])],
  f: ['DOUBLE', () => pick([-1.5, -1, 0, 0.5, 1, 2.25, 1000000, -1000000])],
  e: ["ENUM('z','y','x')", () => pick(['x', 'y', 'z'])],
};
const NAMES = Object.keys(COLS);
const LITS = {
  a: () => pick([COLS.a[1](), '1.5', '2.0', "'3'", ri(10)]),
  u: () => pick([COLS.u[1](), '-1', '0', '1.5', "'255'"]),
  s: () => "'" + pick(['', 'a', 'A', 'ab', 'abc', 'b', 'aa', 'é', 'e', 'z', 'abcd', 'a ']) + "'",
  m: () => pick([COLS.m[1](), '1', '-1', '1.0005', "'1.5'"]),
  d: () => "'" + pick(['1000-01-01', '1970-01-01', '2024-01-01', '2024-02-29', '9999-12-31', '2024-01-01 00:00:00', '2024-01-01 10:00:00']) + "'",
  t: () => "'" + pick(['1970-01-01 00:00:00', '2024-01-01', '2024-01-01 00:00:00', '2024-01-01 12:30:00', '2024-02-29', '1969-12-31 23:59:59']) + "'",
  f: () => pick([-1.5, -1, 0, 0.5, 1, 2.25, 3, '1e6']),
  e: () => pick(["'x'", "'y'", "'z'", "'w'", '1', '2']),
};
const lit = (c) => { if (chance(0.04)) return 'NULL'; let v = LITS[c](); if (v === '1e6') v = 1000000; if (typeof v === 'string' && (c === 'd' || c === 't' || c === 's' || c === 'e') ) return v; if (c === 'u' || c === 'm' || c === 'a') return String(v); return String(v); };
const colLit = (c, v) => v === null ? 'NULL' : (c === 'u' || c === 'm') ? String(v) : sqlLit(v);
function genRow(id) { return [id].concat(NAMES.map(c => chance(0.12) ? null : COLS[c][1]())); }
const rowSql = (r) => '(' + [String(r[0])].concat(NAMES.map((c, i) => colLit(c, r[i + 1]))).join(',') + ')';

function genIdx() {
  const list = [];
  const k = 2 + ri(5);
  for (let i = 0; i < k; i++) {
    const n = chance(0.5) ? 1 : chance(0.7) ? 2 : 3;
    const cs = [];
    for (let j = 0; j < n; j++) { const c = pick(NAMES); if (!cs.includes(c)) cs.push(c); }
    const parts = cs.map(c => c === 's' && chance(0.3) ? `s(${1 + ri(3)})` : c);
    const uniq = false;
    list.push(parts.join(','));
  }
  return [...new Set(list)];
}
function term(q) {
  const c = chance(0.1) ? 'id' : pick(NAMES);
  const L = () => c === 'id' ? String(ri(260) - 5) : lit(c);
  const col = q + c;
  return pick([
    () => `${col} = ${L()}`,
    () => `${col} = ${L()}`,
    () => `${col} <=> ${L()}`,
    () => `${col} < ${L()}`,
    () => `${col} <= ${L()}`,
    () => `${col} > ${L()}`,
    () => `${col} >= ${L()}`,
    () => `${L()} < ${col}`,
    () => `${L()} >= ${col}`,
    () => `${col} <> ${L()}`,
    () => `${col} BETWEEN ${L()} AND ${L()}`,
    () => `${col} IN (${L()}, ${L()}, ${L()})`,
    () => `${col} IS NULL`,
    () => `${col} IS NOT NULL`,
    () => `${col} NOT IN (${L()}, ${L()})`,
    () => c === 's' ? `${col} LIKE '${pick(['a%', 'ab%', 'A%', '%b', 'a_', '', 'é%', 'ab', 'a\\\\%'])}'` : `${col} > ${L()} AND ${col} < ${L()}`,
    () => `(${col} = ${L()} OR ${col} = ${L()})`,
  ])();
}
function where(q = '') {
  const n = 1 + ri(3);
  let w = term(q);
  for (let i = 1; i < n; i++) w += (chance(0.82) ? ' AND ' : ' OR ') + term(q);
  return chance(0.08) ? `NOT (${w})` : w;
}
function genQuery() {
  const k = ri(9);
  const c = pick(NAMES), c2 = pick(NAMES);
  const dir = () => chance(0.5) ? ' DESC' : '';
  const lim = () => chance(0.7) ? ` LIMIT ${ri(8)}` + (chance(0.3) ? ` OFFSET ${ri(5)}` : '') : '';
  const w = chance(0.9) ? ` WHERE ${where()}` : '';
  switch (k) {
    case 0: return { sql: `SELECT * FROM t${w}`, ordered: false };
    case 1: return { sql: chance(0.5) ? `SELECT id, ${c} FROM t${w} ORDER BY ${c}${dir()}, id${dir()}${lim()}` : pick([`SELECT id, ${c} FROM t${w} ORDER BY 2${dir()}, 1${dir()}${lim()}`, `SELECT id AS ${c2}, ${c} FROM t${w} ORDER BY 2${dir()}, ${c2}${dir()}${lim()}`, `SELECT * FROM t${w} ORDER BY ${2 + ri(NAMES.length)}${dir()}, 1${dir()}${lim()}`, `SELECT ${c} AS ${c2}, id FROM t${w} ORDER BY ${c2}${dir()}, id${dir()}${lim()}`]), ordered: true };
    case 2: return { sql: chance(0.5) ? `SELECT ${c} FROM t${w} ORDER BY ${c}${dir()}${lim()}` : `SELECT ${c} FROM t${w} ORDER BY 1${dir()}${lim()}`, ordered: true };
    case 3: return { sql: chance(0.5) ? `SELECT id, ${c}, ${c2} FROM t${w} ORDER BY id${dir()}${lim()}` : `SELECT id, ${c}, ${c2} FROM t${w} ORDER BY 1${dir()}${lim()}`, ordered: true };
    case 4: return { sql: `SELECT COUNT(*), COUNT(${c}), MIN(${c2}), MAX(${c2}), MIN(id), MAX(id) FROM t${w}`, ordered: true };
    case 5: return { sql: chance(0.5) ? `SELECT ${c}, COUNT(*), MIN(${c2}), MAX(id) FROM t${w} GROUP BY ${c} ORDER BY ${c}${dir()}${lim()}` : pick([`SELECT ${c}, COUNT(*), MIN(${c2}), MAX(id) FROM t${w} GROUP BY 1 ORDER BY 1${dir()}${lim()}`, `SELECT ${c} AS grp, COUNT(*), MIN(${c2}), MAX(id) FROM t${w} GROUP BY grp ORDER BY grp${dir()}${lim()}`, `SELECT ${c} AS id, COUNT(*) AS ${c}, MIN(${c2}), MAX(id) FROM t${w} GROUP BY 1 ORDER BY 1${dir()}${lim()}`]), ordered: true };
    case 6: return { sql: chance(0.5) ? `SELECT DISTINCT ${c}, ${c2} FROM t${w} ORDER BY ${c}${dir()}, ${c2}${dir()}${lim()}` : `SELECT DISTINCT ${c}, ${c2} FROM t${w} ORDER BY 1${dir()}, 2${dir()}${lim()}`, ordered: true };
    case 7: {
      const jc = pick(['a', 'u', 's', 'm', 'd', 't', 'id', 'e', 'f']);
      const jc2 = chance(0.8) ? jc : pick(['a', 'u', 'm', 'id', 'f']);
      const jk = pick(['JOIN', 'LEFT JOIN', 'RIGHT JOIN']);
      const extra = chance(0.4) ? ` AND y.${pick(NAMES)} IS NOT NULL` : chance(0.3) ? ` AND ${term('y.')}` : chance(0.3) ? ` AND x.${c} = y.${c}` : '';
      const wj = chance(0.7) ? ` WHERE ${where(chance(0.5) ? 'x.' : 'y.')}` : '';
      const same = (a, b) => (['s', 'd', 't', 'e'].includes(a) || ['s', 'd', 't', 'e'].includes(b)) ? a === b : true;
      const r2 = same(jc, jc2) ? jc2 : jc;
      return { sql: `SELECT x.id, y.id, y.${c} FROM t x ${jk} u y ON x.${jc} = y.${r2}${extra}${wj} ORDER BY x.id, y.id${chance(0.4) ? ` LIMIT ${1 + ri(10)}` : ''}`, ordered: true };
    }
    case 8: {
      const jc = pick(['a', 'u', 's', 'm', 'd', 'id']);
      return { sql: pick([
        `SELECT id FROM t x${chance(0.5) ? ' WHERE ' + where('x.') + ' AND' : ' WHERE'} EXISTS (SELECT 1 FROM u y WHERE y.${jc} = x.${jc}${chance(0.5) ? ' AND ' + term('y.') : ''}) ORDER BY id${lim()}`,
        `SELECT id FROM t WHERE ${jc} IN (SELECT ${jc} FROM u WHERE ${where()}) ORDER BY id${lim()}`,
        `SELECT id FROM t WHERE ${jc} NOT IN (SELECT ${jc} FROM u WHERE ${where()}) ORDER BY id${lim()}`,
        `SELECT id, (SELECT COUNT(*) FROM u y WHERE y.${jc} = x.${jc}) FROM t x WHERE ${where('x.')} ORDER BY id${lim()}`,
        `SELECT id, (SELECT y.id FROM u y WHERE y.${jc} = x.${jc} ORDER BY y.id LIMIT 1) FROM t x ORDER BY id${lim()}`,
      ]), ordered: true };
    }
  }
}
function genDml(nextId) {
  return pick([
    () => `UPDATE t SET ${pick(NAMES)} = ${'NULL'} WHERE ${where()}`,
    () => { const c = pick(NAMES); return `UPDATE t SET ${c} = ${colLit(c, COLS[c][1]())} WHERE ${where()}`; },
    () => `UPDATE t SET id = id + 1000 WHERE ${where()}`,
    () => `DELETE FROM t WHERE ${where()} ORDER BY id LIMIT ${1 + ri(10)}`,
    () => `INSERT INTO t VALUES ${[0, 1, 2].map(i => rowSql(genRow(nextId + i))).join(',')}`,
    () => { const c = pick(NAMES), c2 = pick(NAMES); return `UPDATE t SET ${c} = ${colLit(c, COLS[c][1]())} WHERE ${c2} IS NOT NULL ORDER BY ${c2}, id LIMIT ${1 + ri(20)}`; },
  ])();
}

(async () => {
  let total = 0, mism = 0;
  const names = { my: `positions_i${opt('--port')}_${SEED}`, ni: `positions_ini${SEED}`, ix: `positions_iix${SEED}`, an: `positions_ian${SEED}` };
  for (let round = 0; round < ROUNDS; round++) {
    S = (SEED * 999983 + round * 101) >>> 0;
    const coll = pick(['utf8mb4_bin', 'utf8mb4_0900_ai_ci', 'utf8mb4_bin']);
    const idxT = genIdx(), idxU = genIdx();
    const nT = 70 + ri(150), nU = chance(0.5) ? 1 + ri(20) : 70 + ri(60);
    const rowsT = Array.from({ length: nT }, (_, i) => genRow(i + 1));
    const rowsU = Array.from({ length: nU }, (_, i) => genRow(i + 1));
    const heap = chance(0.15);
    const create = (name, idx, withIdx) => `CREATE TABLE ${name} (id INT NOT NULL ${heap ? '' : 'PRIMARY KEY'}, ${NAMES.map(c => c + ' ' + COLS[c][0]).join(', ')}${withIdx ? idx.map((x, i) => `, KEY k${i} (${x})`).join('') : ''}) COLLATE ${coll}`;
    const conns = {};
    const adminM = await connect(MY), adminR = await connect(RS);
    for (const [key, cfg, admin, withIdx] of [['my', MY, adminM, true], ['ni', RS, adminR, false], ['ix', RS, adminR, true], ['an', RS, adminR, true]]) {
      await admin.query(`DROP DATABASE IF EXISTS ${names[key]}`);
      await admin.query(`CREATE DATABASE ${names[key]} COLLATE utf8mb4_0900_ai_ci`);
      const c = await connect(cfg, names[key]);
      await c.query(create('t', idxT, withIdx));
      await c.query(create('u', idxU, withIdx));
      for (const [tn, rs] of [['t', rowsT], ['u', rowsU]]) for (let i = 0; i < rs.length; i += 20) await c.query(`INSERT INTO ${tn} VALUES ${rs.slice(i, i + 20).map(rowSql).join(',')}`);
      conns[key] = c;
    }
    await conns.an.query('ANALYZE TABLE t'); await conns.an.query('ANALYZE TABLE u');
    const meta = { coll, idxT, idxU, nT, nU, heap, round };
    let nextId = 5000;
    const history = [];
    const seen = new Set();
    for (let qi = 0; qi < NQ; qi++) {
      if (chance(0.04)) {
        const sql = genDml(nextId); nextId += 3;
        const res = {};
        for (const k of ['my', 'ni', 'ix', 'an']) res[k] = await exec(conns[k], sql);
        history.push(sql);
        // if mysql rejects, rustsql variants must not have changed data either
        for (const k of ['ni', 'ix', 'an']) {
          const cls = compare(res.my, res[k], false);
          if (cls) { mism++; out.write(JSON.stringify({ ...meta, kind: 'dml', variant: k, cls, sql, m: res.my, r: res[k] }) + '\n'); }
        }
        let diverged = false;
        const m = await exec(conns.my, 'SELECT * FROM t ORDER BY id');
        for (const k of ['ni', 'ix', 'an']) {
          const r = await exec(conns[k], 'SELECT * FROM t ORDER BY id');
          const cls = compare(m, r, true);
          if (cls) { mism++; diverged = true; out.write(JSON.stringify({ ...meta, kind: 'dmlstate', variant: k, cls, sql }) + '\n'); }
        }
        if (diverged) break;
        continue;
      }
      const g = genQuery();
      total++;
      const m = await exec(conns.my, g.sql);
      for (const v of ['ni', 'ix', 'an']) {
        const r = await exec(conns[v], g.sql);
        const cls = compare(m, r, g.ordered);
        if (cls) {
          const sig = v + cls + (r.errno || '');
          mism++;
          out.write(JSON.stringify({ ...meta, kind: 'q', variant: v, cls, sql: g.sql, m: m.rows ? m.rows.slice(0, 6) : m, mn: m.rows?.length, r: r.rows ? r.rows.slice(0, 6) : r, rn: r.rows?.length, history: history.slice(-3) }) + '\n');
          break;
        }
      }
    }
    for (const k of ['my', 'ni', 'ix', 'an']) conns[k].destroy();
    await adminM.query(`DROP DATABASE IF EXISTS ${names.my}`);
    for (const k of ['ni', 'ix', 'an']) await adminR.query(`DROP DATABASE IF EXISTS ${names[k]}`);
    adminM.destroy(); adminR.destroy();
  }
  out.end();
  console.log(JSON.stringify({ seed: SEED, total, mism }));
})().catch(e => { console.error(e.message, e.sql?.slice(0, 300)); process.exit(2); });
