// Seeded random differential fuzzer: MySQL 8.4 (reference) vs RustSQL.
// node fuzz.cjs --port 34130 --seed 1 --rounds 20 --queries 150 [--kinds a,b] [--out file]
const mysql = require('mysql2/promise');
const fs = require('fs');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const PORT = +opt('--port', 34130);
const SEED = +opt('--seed', 1);
const ROUNDS = +opt('--rounds', 10);
const NQ = +opt('--queries', 150);
const KINDS = opt('--kinds', 'mixed,simple,join,group,window,setop,sub,derived,rcte,dml,natural,cond,nested,setnest,rollup,frame,dmlsub').split(',');
const OUT = opt('--out', __dirname + '/fuzz_' + PORT + '_' + SEED + '.jsonl');
const PREP = !args.includes('--noprep');

let S = SEED >>> 0;
const rnd = () => { S = (S + 0x6D2B79F5) >>> 0; let t = S; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const chance = (p) => rnd() < p;

// ---------------- schema ----------------
const DOM = {
  en: () => pick(['z', 'a', 'M', 'b']),
  int: () => pick([-3, -1, 0, 1, 1, 2, 2, 3, 5, 10]),
  str: () => pick(['a', 'b', 'A', 'ab', 'ba', '', 'z', '5', '10', '-1', 'abc', 'B', '2024-01-01']),
  dec: () => pick(['-1.50', '0.00', '1.00', '2.00', '2.50', '10.00', '5.25', '-3.00']),
  date: () => pick(['2024-01-01', '2024-02-29', '2023-12-31', '2024-03-15', '2024-01-02']),
  dbl: () => pick([-1.5, 0, 1, 2, 2.5, 10]),
  dt: () => pick(['2024-01-01 00:00:00', '2024-02-29 12:30:00', '2023-12-31 23:59:59', '2024-01-01 00:00:01']),
  uns: () => pick(['0', '1', '2', '3', '255', '18446744073709551615']),
  time: () => pick(['00:00:00', '12:30:00', '-01:00:00', '23:59:59', '100:00:00']),
  year: () => pick([2023, 2024, 1999, 2000]),
  set: () => pick(['', 'a', 'b', 'a,b', 'c', 'a,c']),
  bin: () => pick(['a', 'A', '', 'ab', '5', '2024-01-01']),
  bit: () => pick([0, 1, 2, 5]),
  flt: () => pick([-1.5, 0, 0.5, 1, 2, 2.25]),
};
const TABLES = {
  t1: [['id', 'int', 'INT NOT NULL PRIMARY KEY'], ['a', 'int', 'INT'], ['b', 'str', 'VARCHAR(12)'], ['c', 'dec', 'DECIMAL(6,2)'], ['d', 'date', 'DATE'], ['e', 'int', 'INT NOT NULL']],
  t2: [['id', 'int', 'INT NOT NULL PRIMARY KEY'], ['a', 'int', 'INT'], ['x', 'int', 'INT'], ['s', 'str', 'VARCHAR(12) COLLATE utf8mb4_0900_ai_ci'], ['f', 'dbl', 'DOUBLE'], ['en', 'en', "ENUM('z','a','M','b')"]],
  t3: [['k', 'int', 'INT NOT NULL PRIMARY KEY'], ['a', 'int', 'INT'], ['b', 'str', 'VARCHAR(12) COLLATE utf8mb4_general_ci'], ['g', 'dec', 'DECIMAL(10,2)'], ['h', 'dt', 'DATETIME']],
  // types that the other tables do not have; only the later kinds use it
  t4: [['id', 'int', 'INT NOT NULL PRIMARY KEY'], ['a', 'int', 'SMALLINT'], ['u', 'uns', 'BIGINT UNSIGNED'], ['tm', 'time', 'TIME'], ['ts', 'dt', 'TIMESTAMP NULL'], ['y', 'year', 'YEAR'], ['st', 'set', "SET('a','b','c')"], ['vb', 'bin', 'VARBINARY(12)'], ['bt', 'bit', 'BIT(4)'], ['fl', 'flt', 'FLOAT'], ['ch', 'str', 'CHAR(10)']],
};
const INDEX_POOL = {
  t1: [['a'], ['b'], ['c'], ['d'], ['a', 'b'], ['e', 'a'], ['b', 'a'], ['e'], ['c', 'd']],
  t2: [['a'], ['x'], ['s'], ['a', 'x'], ['x', 'a'], ['f']],
  t3: [['a'], ['b'], ['g'], ['a', 'b'], ['h'], ['b', 'g']],
  t4: [['a'], ['u'], ['tm'], ['ts'], ['y'], ['vb'], ['ch'], ['a', 'u'], ['y', 'a'], ['fl']],
};
function sqlLit(v) { if (v === null) return 'NULL'; if (typeof v === 'number') return String(v); return "'" + String(v).replace(/\\/g, '\\\\').replace(/'/g, "''") + "'"; }
function genData() {
  const big = chance(0.35);
  const data = {};
  for (const [t, cols] of Object.entries(TABLES)) {
    const n = big ? (t === 't3' || t === 't4' ? ri(30) + 5 : 70 + ri(60)) : (chance(0.08) ? 0 : 1 + ri(9));
    const rows = [];
    for (let i = 0; i < n; i++) {
      rows.push(cols.map(([name, ty, decl], ci) => {
        if (ci === 0) return i + 1;
        if (!decl.includes('NOT NULL') && chance(0.2)) return null;
        if (big && ty === 'int' && name === 'a' && chance(0.6)) return ri(40) - 5;
        if (name === 'e') return ri(4);
        return DOM[ty]();
      }));
    }
    data[t] = rows;
  }
  const idx = {};
  for (const t of Object.keys(TABLES)) {
    idx[t] = [];
    const k = 1 + ri(3);
    for (let i = 0; i < k; i++) { const c = pick(INDEX_POOL[t]); if (!idx[t].some(o => o.join() === c.join())) idx[t].push(c); }
  }
  const uniq = {};
  // With two collations most comparisons between tables are errors, so many rounds have one.
  return { data, idx, big, oneColl: chance(0.7) };
}
function ddl(sch, withIdx) {
  const out = [];
  for (const [t, cols] of Object.entries(TABLES)) {
    const defs = cols.map(([n, , d]) => `${n} ${sch.oneColl ? d.replace('utf8mb4_general_ci', 'utf8mb4_0900_ai_ci') : d}`);
    if (withIdx) sch.idx[t].forEach((c, i) => defs.push(`KEY i_${t}_${i} (${c.join(',')})`));
    out.push(`CREATE TABLE ${t} (${defs.join(', ')})`);
    for (let i = 0; i < sch.data[t].length; i += 30) out.push(`INSERT INTO ${t} VALUES ` + sch.data[t].slice(i, i + 30).map(r => '(' + r.map(sqlLit).join(',') + ')').join(','));
  }
  out.push('CREATE VIEW v1 AS SELECT id, a, b, c FROM t1 WHERE e >= 1');
  out.push('CREATE VIEW v2 AS SELECT a, COUNT(*) AS n, SUM(x) AS sx FROM t2 GROUP BY a');
  out.push('CREATE VIEW v3 AS SELECT id, a, b FROM t1 UNION ALL SELECT k, a, b COLLATE utf8mb4_0900_ai_ci FROM t3');
  out.push('CREATE VIEW v4 AS SELECT p.id, p.a, p.b, r.x, r.s FROM t1 p LEFT JOIN t2 r ON p.a = r.a WHERE EXISTS (SELECT 1 FROM t3 q WHERE q.a = p.a)');
  return out;
}

// ---------------- expression trees ----------------
// node = {t: template string with $0 $1.., k: [children]}  | string. render() is recursive; shrinking replaces nodes.
const N = (t, ...k) => ({ t, k });
const L = (v) => ({ lit: v });
const B = (type, node) => node; // marker
function render(n, params) {
  if (typeof n === 'string') return n;
  if (n.lit !== undefined) {
    if (params && n.lit !== null) { params.push(typeof n.lit === 'string' ? n.lit : n.lit); return '?'; }
    return sqlLit(n.lit);
  }
  return n.t.replace(/\$(\d+)/g, (_, i) => render(n.k[+i], params));
}
// scope: [{ref, ty}]
const colsOf = (alias, t) => TABLES[t].map(([n, ty]) => ({ ref: `${alias}.${n}`, ty, name: n }));
function litOf(ty) {
  if (chance(0.06)) return L(null);
  return L(DOM[ty]());
}
function colOf(scope, ty) { const c = scope.filter(s => s.ty === ty); return c.length ? pick(c).ref : null; }
function expr(scope, ty, d) {
  const col = colOf(scope, ty);
  if (d <= 0 || chance(0.55)) return col && chance(0.8) ? col : litOf(ty);
  switch (ty) {
    case 'int': return pick([
      () => N('($0 + $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('($0 - $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('($0 * $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('(-$0)', expr(scope, 'int', d - 1)),
      () => N('ABS($0)', expr(scope, 'int', d - 1)),
      () => N('MOD($0, $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('($0 % $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('IF($0, $1, $2)', pred(scope, d - 1), expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('CASE WHEN $0 THEN $1 ELSE $2 END', pred(scope, d - 1), expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('CASE $0 WHEN $1 THEN $2 WHEN $3 THEN 7 END', expr(scope, 'int', d - 1), litOf('int'), expr(scope, 'int', d - 1), litOf('int')),
      () => N('COALESCE($0, $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('IFNULL($0, $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('NULLIF($0, $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('LENGTH($0)', expr(scope, 'str', d - 1)),
      () => N('DATEDIFF($0, $1)', expr(scope, 'date', d - 1), expr(scope, 'date', d - 1)),
      () => N('YEAR($0)', expr(scope, 'date', d - 1)),
      () => N('LOCATE($0, $1)', expr(scope, 'str', d - 1), expr(scope, 'str', d - 1)),
      () => N('($0)', pred(scope, d - 1)),
    ])();
    case 'str': return pick([
      () => N('CONCAT($0, $1)', expr(scope, 'str', d - 1), expr(scope, 'str', d - 1)),
      () => N('CONCAT_WS($0, $1, $2)', litOf('str'), expr(scope, 'str', d - 1), expr(scope, 'int', d - 1)),
      () => N('UPPER($0)', expr(scope, 'str', d - 1)),
      () => N('LOWER($0)', expr(scope, 'str', d - 1)),
      () => N('SUBSTRING($0, $1)', expr(scope, 'str', d - 1), L(pick([1, 2, -1, -2, 0]))),
      () => N('SUBSTRING($0, $1, $2)', expr(scope, 'str', d - 1), L(pick([1, 2, -1, 0])), L(pick([0, 1, 2, -1]))),
      () => N('LEFT($0, $1)', expr(scope, 'str', d - 1), L(pick([0, 1, 2, -1]))),
      () => N('REPLACE($0, $1, $2)', expr(scope, 'str', d - 1), L(pick(['a', 'b', ''])), L(pick(['x', '', 'aa']))),
      () => N('REVERSE($0)', expr(scope, 'str', d - 1)),
      () => N('LPAD($0, $1, $2)', expr(scope, 'str', d - 1), L(pick([0, 2, 5, -1])), L(pick(['x', 'ab', '']))),
      () => N('IF($0, $1, $2)', pred(scope, d - 1), expr(scope, 'str', d - 1), expr(scope, 'str', d - 1)),
      () => N('COALESCE($0, $1)', expr(scope, 'str', d - 1), expr(scope, 'str', d - 1)),
      () => N('NULLIF($0, $1)', expr(scope, 'str', d - 1), expr(scope, 'str', d - 1)),
      () => N('IF($0, $1, $2)', pred(scope, d - 1), expr(scope, 'str', d - 1), expr(scope, 'int', d - 1)),
      () => N('COALESCE($0, $1)', expr(scope, 'int', d - 1), expr(scope, 'str', d - 1)),
      () => N('CASE WHEN $0 THEN $1 ELSE $2 END', pred(scope, d - 1), expr(scope, 'int', d - 1), expr(scope, 'str', d - 1)),
      () => colOf(scope, 'en') || expr(scope, 'str', d - 1),
    ])();
    case 'dec': return pick([
      () => N('($0 + $1)', expr(scope, 'dec', d - 1), expr(scope, 'int', d - 1)),
      () => N('($0 - $1)', expr(scope, 'dec', d - 1), expr(scope, 'dec', d - 1)),
      () => N('($0 * $1)', expr(scope, 'dec', d - 1), expr(scope, 'int', d - 1)),
      () => N('($0 / $1)', expr(scope, 'dec', d - 1), expr(scope, 'int', d - 1)),
      () => N('($0 / $1)', expr(scope, 'int', d - 1), expr(scope, 'int', d - 1)),
      () => N('ROUND($0, $1)', expr(scope, 'dec', d - 1), L(pick([0, 1, -1]))),
      () => N('FLOOR($0)', expr(scope, 'dec', d - 1)),
      () => N('CEIL($0)', expr(scope, 'dec', d - 1)),
      () => N('COALESCE($0, $1)', expr(scope, 'dec', d - 1), expr(scope, 'int', d - 1)),
      () => N('CASE WHEN $0 THEN $1 ELSE $2 END', pred(scope, d - 1), expr(scope, 'dec', d - 1), expr(scope, 'int', d - 1)),
    ])();
    case 'date': return pick([
      () => N('DATE_ADD($0, INTERVAL $1 DAY)', expr(scope, 'date', d - 1), L(pick([-1, 0, 1, 31]))),
      () => N('DATE_SUB($0, INTERVAL $1 MONTH)', expr(scope, 'date', d - 1), L(pick([1, 2, 12]))),
      () => N('COALESCE($0, $1)', expr(scope, 'date', d - 1), expr(scope, 'date', d - 1)),
    ])();
    default: return col || litOf(ty);
  }
}
const CMP = ['=', '<>', '<', '<=', '>', '>=', '<=>', '!='];
let BIG = false; let SUBQ_ALLOWED = true; let subDepth = 0; let ALIAS = 0;
function pred(scope, d) {
  if (d > 0 && chance(0.3)) {
    return pick([
      () => N('($0 AND $1)', pred(scope, d - 1), pred(scope, d - 1)),
      () => N('($0 OR $1)', pred(scope, d - 1), pred(scope, d - 1)),
      () => N('(NOT $0)', pred(scope, d - 1)),
    ])();
  }
  const ty = pick(['int', 'int', 'int', 'str', 'str', 'dec', 'date', 'dbl', 'dt']);
  if (SUBQ_ALLOWED && subDepth < 2 && chance(0.14)) return subPred(scope);
  return pick([
    () => N(`($0 ${pick(CMP)} $1)`, expr(scope, ty, d - 1), expr(scope, ty, d - 1)),
    () => N(`($0 ${pick(CMP)} $1)`, expr(scope, ty, d - 1), expr(scope, ty, d - 1)),
    () => N(`($0 ${pick(CMP.slice(0, 6))} $1)`, colOf(scope, ty) || litOf(ty), litOf(ty)),
    () => N(`($0 ${pick(CMP.slice(0, 6))} $1)`, litOf(ty), colOf(scope, ty) || litOf(ty)),
    // implicit conversions
    () => N(`($0 ${pick(CMP.slice(0, 6))} $1)`, expr(scope, 'int', 0), L(pick(['1', '2', '2.0', '1.5', '5', ' 2', '-1']))),
    () => N(`($0 ${pick(CMP.slice(0, 6))} $1)`, expr(scope, 'date', 0), L(pick(['2024-01-01', '2024-01-01 00:00:00', '2024-02-29 12:00:00']))),
    () => N(`($0 ${pick(CMP.slice(0, 6))} $1)`, expr(scope, 'int', 0), expr(scope, 'dec', 0)),
    () => N(`($0 ${pick(CMP.slice(0, 6))} $1)`, expr(scope, 'date', 0), expr(scope, 'dt', 0)),
    () => N('($0 IS NULL)', expr(scope, ty, d - 1)),
    () => N('($0 IS NOT NULL)', expr(scope, ty, d - 1)),
    () => N(`($0 ${pick(['', 'NOT '])}BETWEEN $1 AND $2)`, expr(scope, ty, d - 1), litOf(ty), litOf(ty)),
    () => N(`($0 ${pick(['', 'NOT '])}IN ($1, $2, $3))`, expr(scope, ty, d - 1), litOf(ty), litOf(ty), litOf(ty)),
    () => N(`($0 ${pick(['', 'NOT '])}IN ($1))`, expr(scope, ty, d - 1), litOf(ty)),
    () => N(`($0 ${pick(['', 'NOT '])}LIKE $1)`, expr(scope, 'str', d - 1), L(pick(['a%', '%b', '_', '%', 'a_', 'A%', '', '1%', '%a%']))),
  ])();
}
function subPred(scope) {
  subDepth++;
  const t = pick(['t1', 't2', 't3']);
  const al = 's' + (++ALIAS);
  const inner = colsOf(al, t);
  const ty = pick(['int', 'int', 'str', 'dec']);
  const icol = colOf(inner, ty) || colOf(inner, 'int');
  const cty = colOf(inner, ty) ? ty : 'int';
  const corr = chance(0.6) ? pred(inner.concat(scope), 1) : pred(inner, 1);
  const where = chance(0.75) ? N(' WHERE $0', corr) : '';
  const lhs = expr(scope, cty, 1);
  const r = pick([
    () => N(`(${pick(['', 'NOT '])}EXISTS (SELECT 1 FROM ${t} ${al}$0))`, where),
    () => N(`($0 ${pick(['', 'NOT '])}IN (SELECT ${icol} FROM ${t} ${al}$1))`, lhs, where),
    () => N(`($0 ${pick(CMP.slice(0, 6))} ${pick(['ANY', 'ALL', 'SOME'])} (SELECT ${icol} FROM ${t} ${al}$1))`, lhs, where),
    () => N(`($0 ${pick(CMP.slice(0, 6))} (SELECT ${pick(['MIN', 'MAX'])}(${icol}) FROM ${t} ${al}$1))`, lhs, where),
    () => N(`($0 ${pick(CMP.slice(0, 6))} (SELECT ${pick(['COUNT(*)', 'COUNT(DISTINCT ' + icol + ')'])} FROM ${t} ${al}$1))`, expr(scope, 'int', 1), where),
    () => N(`($0 ${pick(['', 'NOT '])}IN (SELECT ${icol} FROM ${t} ${al}$1 ORDER BY ${al}.${TABLES[t][0][0]} LIMIT 2))`, lhs, where),
  ]);
  let out;
  // MySQL forbids LIMIT inside IN subqueries (error 1235), keep it rare
  const x = ri(20);
  out = x === 0 ? null : null;
  out = r();
  subDepth--;
  return out;
}

// ---------------- queries ----------------
// query = {parts...}; build() returns node; items with aliases
function selectItems(scope, n) {
  const items = [];
  for (let i = 0; i < n; i++) {
    const ty = pick(['int', 'int', 'str', 'dec', 'date', 'dbl', 'dt']);
    let e = chance(0.7) ? (colOf(scope, ty) || expr(scope, ty, 1)) : expr(scope, ty, 2);
    if (SUBQ_ALLOWED && subDepth < 1 && chance(0.06)) {
      subDepth++;
      const t = pick(['t1', 't2', 't3']), al = 's' + (++ALIAS), inner = colsOf(al, t);
      const ic = colOf(inner, 'int');
      e = N(`(SELECT ${pick(['MAX', 'MIN', 'SUM', 'COUNT', 'AVG'])}(${ic}) FROM ${t} ${al} WHERE $0)`, pred(inner.concat(scope), 1));
      subDepth--;
    }
    items.push({ e, a: 'c' + i });
  }
  return items;
}
function renderItems(items) { return N(items.map((it, i) => `$${i} AS ${it.a}`).join(', '), ...items.map(it => it.e)); }
const POSITIONAL = args.includes('--positional');
function orderAll(n) { const byPos = POSITIONAL || chance(0.5); return Array.from({ length: n }, (_, i) => (byPos ? (i + 1) : 'c' + i) + (chance(0.35) ? ' DESC' : '')).join(', '); }
function orderPos(n) { return Array.from({ length: n }, (_, i) => (i + 1) + (chance(0.35) ? ' DESC' : '')).join(', '); }
function orderAl(items) { return items.map(it => it.a + (chance(0.35) ? ' DESC' : '')).join(', '); }

// Query object: {sel:[items], distinct, from: node, joins:[{kind,table,alias,on}], where, group, having, order, limit, pre, post}
function toNode(q) {
  if (q.raw) return q.raw;
  const parts = []; const kids = [];
  const add = (s, ...k) => { let off = kids.length; parts.push(s.replace(/\$(\d+)/g, (_, i) => '$' + (off + +i))); kids.push(...k); };
  if (q.pre) add('$0 ', q.pre);
  add('SELECT ' + (q.distinct ? 'DISTINCT ' : '') + '$0', renderItems(q.sel));
  add(' FROM ' + q.from);
  for (const j of q.joins || []) {
    if (j.on) add(` ${j.kind} ${j.src} ON $0`, j.on);
    else add(` ${j.kind} ${j.src}${j.using ? ' USING (' + j.using + ')' : ''}`);
  }
  if (q.where) add(' WHERE $0', q.where);
  if (q.group) add(' GROUP BY ' + q.group);
  if (q.having) add(' HAVING $0', q.having);
  if (q.order) add(' ORDER BY ' + q.order);
  if (q.limit) add(' LIMIT ' + q.limit);
  return { t: parts.join(''), k: kids };
}
function genJoinFrom(maxJ) {
  const t0 = pick(['t1', 't2', 't3', 't1', 'v1']);
  let scope = t0 === 'v1' ? colsOf('q0', 't1').filter(c => ['id', 'a', 'b', 'c'].includes(c.name)) : colsOf('q0', t0);
  const q = { from: `${t0} q0`, joins: [] };
  const n = BIG ? (chance(0.8) ? ri(2) : 2) : ri(maxJ + 1);
  for (let i = 1; i <= n; i++) {
    const t = BIG && i > 1 ? 't3' : pick(['t1', 't2', 't3']), al = 'q' + i, s = colsOf(al, t);
    const kind = pick(['JOIN', 'INNER JOIN', 'LEFT JOIN', 'LEFT JOIN', 'RIGHT JOIN', 'CROSS JOIN', ',', 'STRAIGHT_JOIN_SKIP']);
    const k2 = kind === 'STRAIGHT_JOIN_SKIP' ? 'LEFT OUTER JOIN' : kind;
    let on = null;
    if (k2 !== 'CROSS JOIN' && k2 !== ',') {
      const eqty = pick(['int', 'int', 'int', 'str', 'dec']);
      const a = colOf(scope, eqty), b = colOf(s, eqty);
      const eq = a && b ? N('$0 = $1', a, b) : N('$0 = $1', colOf(scope, 'int'), colOf(s, 'int'));
      const r = rnd();
      on = r < 0.45 ? eq : r < 0.75 ? N('$0 AND $1', eq, pred(scope.concat(s), 1)) : r < 0.85 ? N('$0 OR $1', eq, pred(scope.concat(s), 1)) : r < 0.93 ? pred(scope.concat(s), 2) : N('$0 AND $1', eq, N('$0 = $1', colOf(scope, 'int'), colOf(s, 'int')));
    }
    // a comma join followed by ON-join changes name scoping; only allow comma as last
    const useKind = (k2 === ',' && i !== n) ? 'CROSS JOIN' : k2;
    q.joins.push({ kind: useKind, src: `${t} ${al}`, on });
    scope = scope.concat(s);
  }
  return { q, scope };
}
function genSimple(maxJ) {
  const { q, scope } = genJoinFrom(maxJ);
  q.sel = selectItems(scope, 1 + ri(4));
  q.distinct = chance(0.12);
  if (chance(0.8)) q.where = pred(scope, 2);
  if (chance(0.45)) { q.order = orderAll(q.sel.length); if (chance(0.6)) q.limit = chance(0.5) ? `${ri(6)}` : `${ri(4)}, ${ri(6)}`; }
  else if (q.joins.length >= 1) { /* unordered */ }
  return { q, ordered: !!q.order, scope };
}
function genNatural() {
  const ts = ['t1', 't2', 't3'];
  const t0 = pick(ts), t1 = pick(ts);
  let kind = pick(['NATURAL JOIN', 'NATURAL LEFT JOIN', 'NATURAL RIGHT JOIN', 'JOIN', 'LEFT JOIN', 'RIGHT JOIN']);
  const names = (t) => TABLES[t].map(c => c[0]);
  const common = names(t0).filter(n => names(t1).includes(n));
  let using = null;
  if (!kind.startsWith('NATURAL')) {
    if (!common.length) kind = 'NATURAL JOIN';
    else { const c = common.slice().sort(() => rnd() - 0.5); using = c.slice(0, 1 + ri(c.length)).join(','); }
  }
  const q = { from: `${t0} q0`, joins: [{ kind, src: `${t1} q1`, using }] };
  let third = null;
  if (chance(0.45)) {
    third = pick(ts);
    let k3 = pick(['NATURAL JOIN', 'NATURAL LEFT JOIN', 'NATURAL RIGHT JOIN', 'JOIN', 'LEFT JOIN', 'RIGHT JOIN']);
    const have = [...new Set(names(t0).concat(names(t1)))];
    const com3 = have.filter(n => names(third).includes(n));
    let u3 = null;
    if (!k3.startsWith('NATURAL')) { if (!com3.length) k3 = 'NATURAL JOIN'; else u3 = pick(com3); }
    q.joins.push({ kind: k3, src: `${third} q2`, using: u3 });
  }
  const unq = [...new Set(names(t0).concat(names(t1), third ? names(third) : []))];
  const scope = colsOf('q0', t0).concat(colsOf('q1', t1), third ? colsOf('q2', third) : []);
  if (chance(0.5)) {
    q.sel = [{ e: '*', a: null }];
    q.raw = null;
  } else {
    q.sel = [];
    const n = 1 + ri(4);
    for (let i = 0; i < n; i++) q.sel.push({ e: chance(0.65) ? pick(unq) : pick(scope).ref, a: 'c' + i });
  }
  if (chance(0.55)) {
    const u = pick(unq);
    const ty = (TABLES.t1.concat(TABLES.t2, TABLES.t3).find(c => c[0] === u))[1];
    q.where = chance(0.6) ? N(`${u} ${pick(['=', '<>', '<', '>'])} $0`, litOf(ty)) : chance(0.5) ? N(`${u} IS ${pick(['', 'NOT '])}NULL`) : pred(scope, 1);
  }
  const node = toNode(q.sel[0].a === null ? Object.assign({}, q, { sel: [{ e: '*', a: null }] }) : q);
  if (q.sel[0].a === null) node.t = node.t.replace('$0 AS null', '$0');
  return { q, ordered: false, fixStar: true };
}
function genGroup() {
  const { q, scope } = genJoinFrom(2);
  const gcols = [];
  const ng = ri(3);
  for (let i = 0; i < ng; i++) gcols.push(chance(0.85) ? pick(scope).ref : expr(scope, pick(['int', 'str', 'date']), 1));
  const aggs = () => {
    const c = pick(scope);
    const num = colOf(scope, pick(['int', 'int', 'dec', 'dbl'])) || colOf(scope, 'int');
    return pick([
      () => 'COUNT(*)',
      () => `COUNT(${c.ref})`,
      () => `COUNT(DISTINCT ${c.ref})`,
      () => `SUM(${num})`,
      () => `SUM(DISTINCT ${num})`,
      () => `AVG(${num})`,
      () => `AVG(DISTINCT ${num})`,
      () => `MIN(${c.ref})`,
      () => `MAX(${c.ref})`,
      () => `MIN(DISTINCT ${c.ref})`,
      () => N('SUM($0)', expr(scope, 'int', 2)),
      () => N('COUNT($0)', pred(scope, 1)),
      () => N('MAX($0)', expr(scope, pick(['int', 'str', 'dec', 'date']), 2)),
      () => `GROUP_CONCAT(${c.ref} ORDER BY ${c.ref} SEPARATOR '|')`,
      () => `GROUP_CONCAT(DISTINCT ${c.ref} ORDER BY ${c.ref} DESC)`,
      () => `COUNT(DISTINCT ${c.ref})`,
      () => N(`(SUM(${num}) + COUNT(*) * $0)`, litOf('int')),
    ])();
  };
  const groupStrs = gcols.map(g => typeof g === 'string' ? g : render(g, null));
  q.sel = [];
  gcols.forEach((g, i) => q.sel.push({ e: groupStrs[i], a: 'g' + i }));
  const na = 1 + ri(3);
  for (let i = 0; i < na; i++) q.sel.push({ e: aggs(), a: 'a' + i });
  if (ng) {
    const how = rnd();
    q.group = how < 0.3 ? gcols.map((_, i) => i + 1).join(', ') : how < 0.5 ? gcols.map((_, i) => 'g' + i).join(', ') : groupStrs.join(', ');
    if (how >= 0.3 && how < 0.5 && chance(0.4)) { const clash = pick(['a', 'b', 'id', 's', 'x', 'e']); q.sel[0].a = clash; q.group = q.group.replace(/\bg0\b/, clash); }
  }
  if (chance(0.6)) q.where = pred(scope, 1);
  if (chance(0.35)) {
    const prev = SUBQ_ALLOWED; SUBQ_ALLOWED = false;
    q.having = pick([
      () => N(`COUNT(*) ${pick(CMP.slice(0, 6))} $0`, L(ri(4))),
      () => N(`$0 ${pick(CMP.slice(0, 6))} $1`, aggs(), L(pick([0, 1, 2, 5]))),
      () => `a0 IS NOT NULL`,
      () => N(`a0 ${pick(CMP.slice(0, 6))} $0`, L(pick([0, 1, 2]))),
      () => ng ? N(`g0 ${pick(CMP.slice(0, 6))} $0`, L(pick([0, 1, 2, 'a', 'B']))) : 'COUNT(*) > 0',
      () => N(`${q.sel[0].a} ${pick(CMP.slice(0, 6))} $0`, L(pick([0, 1, 'a']))),
    ])();
    SUBQ_ALLOWED = prev;
  }
  if (chance(0.4)) { q.order = chance(0.5) ? orderPos(q.sel.length) : orderAl(q.sel); if (chance(0.4)) q.limit = `${ri(4)}, ${ri(5) + 1}`; }
  return { q, ordered: !!q.order };
}
function genWindow() {
  const { q, scope } = genJoinFrom(chance(0.3) ? 1 : 0);
  // unique ordering: ids of every table
  const ids = [scope[0].ref].concat(q.joins.map((_, i) => scope.find(c => c.ref.startsWith('q' + (i + 1) + '.')).ref));
  const items = [{ e: ids[0], a: 'k0' }];
  for (let i = 1; i < ids.length; i++) items.push({ e: ids[i], a: 'k' + i });
  const nw = 1 + ri(3);
  for (let i = 0; i < nw; i++) {
    const part = chance(0.55) ? 'PARTITION BY ' + pick(scope).ref + ' ' : '';
    const okey = pick(scope);
    const dir = chance(0.4) ? ' DESC' : '';
    const total = `ORDER BY ${okey.ref}${dir}, ${ids.join(', ')}`;
    const peers = `ORDER BY ${okey.ref}${dir}`;
    const num = colOf(scope, pick(['int', 'int', 'dec', 'dbl'])) || colOf(scope, 'int');
    const c = pick(scope);
    const bound = () => pick(['UNBOUNDED PRECEDING', '1 PRECEDING', '2 PRECEDING', 'CURRENT ROW', '1 FOLLOWING', '2 FOLLOWING', 'UNBOUNDED FOLLOWING', '0 PRECEDING']);
    let frame = '';
    let ord = total;
    const r = rnd();
    if (r < 0.3) {
      const rank = (s) => s === 'UNBOUNDED PRECEDING' ? 0 : s.endsWith('PRECEDING') ? 1 : s === 'CURRENT ROW' ? 2 : s === 'UNBOUNDED FOLLOWING' ? 4 : 3;
      let a = bound(), b = bound();
      if (rank(a) > rank(b)) [a, b] = [b, a];
      if (a === 'UNBOUNDED FOLLOWING') a = 'CURRENT ROW';
      if (b === 'UNBOUNDED PRECEDING') b = 'CURRENT ROW';
      frame = chance(0.85) ? ` ROWS BETWEEN ${a} AND ${b}` : ` ROWS ${pick(['UNBOUNDED PRECEDING', '1 PRECEDING', 'CURRENT ROW', '2 PRECEDING'])}`;
    } else if (r < 0.55 && (okey.ty === 'int' || okey.ty === 'dec' || okey.ty === 'dbl' || okey.ty === 'date' || okey.ty === 'dt')) {
      ord = peers;
      const off = () => okey.ty === 'date' || okey.ty === 'dt' ? `INTERVAL ${pick([0, 1, 2, 60])} ${pick(['DAY', 'DAY', 'MONTH', 'HOUR'])}` : String(pick([0, 1, 2, 3, 10, 1.5]));
      const lo = pick(['UNBOUNDED PRECEDING', off() + ' PRECEDING', 'CURRENT ROW', off() + ' FOLLOWING']);
      let hi = pick(['UNBOUNDED FOLLOWING', off() + ' FOLLOWING', 'CURRENT ROW', off() + ' PRECEDING']);
      const rank = (s) => s === 'UNBOUNDED PRECEDING' ? 0 : s.endsWith('PRECEDING') ? 1 : s === 'CURRENT ROW' ? 2 : s === 'UNBOUNDED FOLLOWING' ? 4 : 3;
      if (rank(lo) > rank(hi)) hi = 'UNBOUNDED FOLLOWING';
      frame = ` RANGE BETWEEN ${lo} AND ${hi}`;
    } else if (r < 0.75) ord = peers;
    const agg = pick(['SUM', 'COUNT', 'AVG', 'MIN', 'MAX', 'COUNTSTAR', 'FIRST_VALUE', 'LAST_VALUE']);
    const rankFn = chance(0.3);
    let f;
    if (rankFn) {
      f = pick(['ROW_NUMBER()', 'RANK()', 'DENSE_RANK()', `LAG(${c.ref})`, `LEAD(${c.ref})`, `LAG(${c.ref}, 2)`, `LEAD(${c.ref}, 0)`, `LAG(${num}, 1, -9)`, `LEAD(${num}, 2, 0)`]);
      frame = '';
      if (f.startsWith('LAG') || f.startsWith('LEAD') || f === 'ROW_NUMBER()') ord = total;
    } else {
      f = agg === 'COUNTSTAR' ? 'COUNT(*)' : agg === 'SUM' || agg === 'AVG' ? `${agg}(${num})` : `${agg}(${c.ref})`;
      if (agg === 'FIRST_VALUE' || agg === 'LAST_VALUE') { if (ord !== total && !frame.startsWith(' RANGE')) ord = total; if (frame.startsWith(' RANGE')) f = 'COUNT(*)'; }
    }
    let over = `${part}${ord}${frame}`;
    if (!rankFn && !frame && chance(0.12)) over = part.trim();
    if (!rankFn && !frame && over === part.trim() && (f.startsWith('FIRST') || f.startsWith('LAST'))) f = 'COUNT(*)';
    items.push({ e: `${f} OVER (${over})`, a: 'w' + i });
  }
  q.sel = items;
  if (chance(0.4)) q.where = pred(scope, 1);
  q.order = ids.map((_, i) => 'k' + i).join(', ');
  if (chance(0.2)) q.limit = `${ri(3)}, ${1 + ri(5)}`;
  return { q, ordered: true };
}
function genSetop() {
  const tys = Array.from({ length: 1 + ri(3) }, () => pick(['int', 'int', 'str', 'dec', 'date']));
  const branch = () => {
    const t = pick(['t1', 't2', 't3']), al = 'u' + (++ALIAS), s = colsOf(al, t);
    const sel = tys.map((ty, i) => { const tt = chance(0.1) ? pick(['int', 'str', 'dec']) : ty; return { e: chance(0.8) ? (colOf(s, tt) || litOf(tt)) : expr(s, tt, 1), a: 'c' + i }; });
    const q = { sel, from: `${t} ${al}`, distinct: chance(0.1) };
    if (chance(0.55)) q.where = pred(s, 1);
    if (chance(0.15)) { q.order = orderAll(tys.length); q.limit = `${ri(5)}`; return N('($0)', toNode(q)); }
    return toNode(q);
  };
  const op = () => pick(['UNION', 'UNION ALL', 'INTERSECT', 'INTERSECT ALL', 'EXCEPT', 'EXCEPT ALL', 'UNION DISTINCT']);
  const tree = (d) => {
    if (d <= 0 || chance(0.4)) return branch();
    const l = tree(d - 1), r = tree(d - 1);
    const o = op();
    const par = (x) => chance(0.35) ? N('($0)', x) : x;
    return N(`$0 ${o} $1`, par(l), par(r));
  };
  const o = op();
  let node = N(`$0 ${o} $1`, tree(2), tree(1));
  if (chance(0.3)) node = N(`$0 ${op()} $1`, node, branch());
  let ordered = false;
  if (chance(0.45)) {
    node = N(`$0 ORDER BY ${orderPos(tys.length)}` + (chance(0.6) ? ` LIMIT ${ri(7)}` + (chance(0.5) ? ` OFFSET ${ri(3)}` : '') : ''), node);
    ordered = true;
  }
  return { q: { raw: node }, ordered };
}
function genDerived() {
  const kind = pick(['derived', 'lateral', 'cte', 'view', 'view', 'lateral', 'cte']);
  if (kind === 'view') {
    const q = {};
    const which = pick(['v1', 'v2']);
    const scope = which === 'v1' ? colsOf('w', 't1').filter(c => ['id', 'a', 'b', 'c'].includes(c.name)) : [{ ref: 'w.a', ty: 'int' }, { ref: 'w.n', ty: 'int' }, { ref: 'w.sx', ty: 'int' }];
    const t = pick(['t1', 't2', 't3']), s = colsOf('j', t);
    q.from = `${which} w`;
    if (chance(0.5)) q.joins = [{ kind: pick(['JOIN', 'LEFT JOIN', 'RIGHT JOIN']), src: `${t} j`, on: N('$0 = $1', colOf(scope, 'int'), colOf(s, 'int')) }];
    const all = q.joins ? scope.concat(s) : scope;
    q.sel = selectItems(all, 1 + ri(3));
    if (chance(0.8)) q.where = pred(all, 2);
    if (chance(0.4)) q.order = orderAll(q.sel.length);
    return { q, ordered: !!q.order };
  }
  // inner query
  const t = pick(['t1', 't2', 't3']), al = 'i' + (++ALIAS), s = colsOf(al, t);
  const inner = { sel: [{ e: colOf(s, 'int'), a: 'p' }, { e: expr(s, 'int', 1), a: 'r' }, { e: expr(s, 'str', 1), a: 'st' }], from: `${t} ${al}` };
  if (chance(0.5)) inner.where = pred(s, 1);
  let grouped = false;
  if (chance(0.35)) { inner.sel = [{ e: colOf(s, 'int'), a: 'p' }, { e: 'COUNT(*)', a: 'r' }, { e: `MAX(${colOf(s, 'str') || colOf(s, 'int')})`, a: 'st' }]; inner.group = 'p'; grouped = true; }
  else if (chance(0.25)) { inner.distinct = true; }
  if (chance(0.25)) { inner.order = 'p, r, st'; inner.limit = `${ri(6)}`; }
  const dsc = (a) => [{ ref: a + '.p', ty: 'int' }, { ref: a + '.r', ty: 'int' }, { ref: a + '.st', ty: 'str' }];
  const ot = pick(['t1', 't2', 't3']), os = colsOf('o', ot);
  if (kind === 'derived') {
    const jk = pick([null, 'JOIN', 'LEFT JOIN', 'RIGHT JOIN']);
    const scope = jk ? os.concat(dsc('dt')) : dsc('dt');
    const q = { from: jk ? `${ot} o` : '', joins: [] };
    const node = toNode(inner);
    if (jk) q.joins.push({ kind: jk, src: '(__D__) dt', on: N('$0 = $1', colOf(os, 'int'), pick(['dt.p', 'dt.r'])) });
    else q.from = '(__D__) dt';
    q.sel = selectItems(scope, 1 + ri(4));
    if (chance(0.7)) q.where = pred(scope, 2);
    if (chance(0.35)) { q.order = orderAll(q.sel.length); if (chance(0.5)) q.limit = `${ri(5)}`; }
    const full = toNode(q);
    return { q: { raw: sub(full, '__D__', node) }, ordered: !!q.order };
  }
  if (kind === 'lateral') {
    // correlate inner with outer
    inner.where = chance(0.8) ? N('$0 = $1', colOf(s, 'int'), colOf(os, 'int')) : pred(s.concat(os), 1);
    if (chance(0.3)) inner.where = N('$0 AND $1', inner.where, pred(s.concat(os), 1));
    if (chance(0.35)) { inner.group = undefined; inner.distinct = false; inner.sel = [{ e: `COUNT(*)`, a: 'p' }, { e: `SUM(${colOf(s, 'int')})`, a: 'r' }, { e: `MIN(${colOf(s, 'str') || colOf(s, 'int')})`, a: 'st' }]; inner.order = undefined; inner.limit = undefined; grouped = true; }
    const jk = pick(['JOIN', 'LEFT JOIN', 'CROSS JOIN', ',']);
    const q = { from: `${ot} o`, joins: [{ kind: jk, src: 'LATERAL (__D__) dt', on: jk === 'JOIN' || jk === 'LEFT JOIN' ? (chance(0.6) ? 'TRUE' : N('$0 = $1', colOf(os, 'int'), 'dt.r')) : null }] };
    const scope = os.concat(dsc('dt'));
    q.sel = selectItems(scope, 1 + ri(4));
    if (chance(0.45)) q.where = pred(scope, 1);
    if (chance(0.35)) q.order = orderAll(q.sel.length);
    return { q: { raw: sub(toNode(q), '__D__', toNode(inner)) }, ordered: !!q.order };
  }
  // cte
  const scope = dsc('x').concat(dsc('y'));
  const q = { from: 'cte x', joins: [{ kind: pick(['JOIN', 'LEFT JOIN', 'CROSS JOIN']), src: 'cte y', on: null }] };
  if (q.joins[0].kind !== 'CROSS JOIN') q.joins[0].on = N('x.p = y.$0', pick(['p', 'r']));
  q.sel = selectItems(scope, 1 + ri(4));
  if (chance(0.6)) q.where = chance(0.3) ? N('x.r >= (SELECT AVG(r) FROM cte)') : pred(scope, 1);
  if (chance(0.3)) q.order = orderAll(q.sel.length);
  return { q: { raw: N('WITH cte AS ($0) $1', toNode(inner), toNode(q)) }, ordered: !!q.order };
}
function sub(node, marker, child) {
  if (typeof node === 'string') { if (node.includes(marker)) return N(node.replace(marker, '$0'), child); return node; }
  if (node.lit !== undefined) return node;
  if (node.t.includes(marker)) return { t: node.t.replace(marker, '$' + node.k.length), k: node.k.concat([child]) };
  return { t: node.t, k: node.k.map(k => sub(k, marker, child)) };
}
function genRcte() {
  const q = pick([
    () => {
      const t = pick(['t1', 't2']), s = colsOf('z', t);
      return N(`WITH RECURSIVE r(n, depth) AS (SELECT z.id, 0 FROM ${t} z WHERE $0 ${pick(['UNION', 'UNION ALL'])} SELECT z.id, r.depth + 1 FROM r JOIN ${t} z ON z.id = r.n + ${pick([1, 2, 3])} WHERE r.depth < ${ri(5)} AND $1) SELECT n, depth FROM r ORDER BY n, depth`, pred(s, 1), pred(s, 1));
    },
    () => N(`WITH RECURSIVE r(n) AS (SELECT ${ri(5) - 2} ${pick(['UNION', 'UNION ALL'])} SELECT ${pick(['n + 1', '(n + 2) % 5', 'n * 2 + 1'])} FROM r WHERE n < ${ri(8)} ${pick(['', 'LIMIT 6'])}) SELECT r.n, COUNT(t.id), MIN(t.b) FROM r LEFT JOIN t1 t ON t.a = r.n GROUP BY r.n ORDER BY r.n`),
    () => {
      return N(`WITH RECURSIVE r(id, a, lvl) AS (SELECT id, a, 1 FROM t1 WHERE a IS NULL OR a < $0 UNION ALL SELECT c.id, c.a, r.lvl + 1 FROM r, t1 c WHERE c.a = r.id AND r.lvl < 4) SELECT id, a, lvl FROM r ORDER BY id, a, lvl`, L(ri(3)));
    },
    () => N(`WITH RECURSIVE r(s, n) AS (SELECT CAST($0 AS CHAR(40)), 0 UNION ALL SELECT CONCAT(s, $1), n + 1 FROM r WHERE n < ${ri(5)}) SELECT s, n FROM r ORDER BY n`, L(pick(['a', '', 'xy'])), L(pick(['a', '-', 'bc']))),
    () => N(`WITH RECURSIVE r(s, n) AS (SELECT $0, 0 UNION ALL SELECT CONCAT(s, $1), n + 1 FROM r WHERE n < ${1 + ri(4)}) SELECT s, n FROM r ORDER BY n`, L(pick(['a', '', 'xy'])), L(pick(['a', '-', 'bc']))),
    () => N(`WITH RECURSIVE r(v, n) AS (SELECT ${pick(['1', '1.5', '0.25'])}, 0 UNION ALL SELECT v ${pick(['* 2', '+ 0.125', '/ 2', '* 1.5'])}, n + 1 FROM r WHERE n < ${1 + ri(5)}) SELECT v, n FROM r ORDER BY n`),
  ])();
  return { q: { raw: q }, ordered: true };
}
function genSub() {
  const t = pick(['t1', 't2', 't3']), s = colsOf('m', t);
  const q = { from: `${t} m`, sel: selectItems(s, 1 + ri(3)) };
  q.where = chance(0.7) ? subPred(s) : N('($0 ' + pick(['AND', 'OR']) + ' $1)', subPred(s), subPred(s));
  if (chance(0.25)) q.where = N('NOT $0', q.where);
  if (chance(0.3)) q.order = orderAll(q.sel.length);
  if (chance(0.2)) {
    // grouped with correlated subquery in having / select
    const g = colOf(s, 'int');
    const u = pick(['t1', 't2', 't3']), w = colsOf('h' + (++ALIAS), u);
    const al = w[0].ref.split('.')[0];
    return { q: { raw: N(`SELECT ${g} AS g, COUNT(*) AS n, (SELECT COUNT(*) FROM ${u} ${al} WHERE ${al}.a = ${g}) AS k FROM ${t} m GROUP BY ${g} HAVING $0`, chance(0.5) ? N(`${g} IN (SELECT ${al}.a FROM ${u} ${al})`) : N(`COUNT(*) ${pick(['>', '<=', '='])} (SELECT COUNT(*) FROM ${u} ${al} WHERE ${al}.a = ${g})`)) }, ordered: false };
  }
  return { q, ordered: !!q.order };
}
function genDml() {
  const s1 = colsOf('p', 't1'), s2 = colsOf('r', 't2');
  const q = pick([
    () => ({ t: 't1', n: N(`UPDATE t1 p ${pick(['JOIN', 'LEFT JOIN'])} t2 r ON p.a = r.a SET p.${pick(['a = p.a + 1', 'e = p.e + 1', "b = CONCAT(IFNULL(r.s,'n'), 'u')", 'c = p.c + 1'])} WHERE $0`, pred(s1.concat(s2), 1)) }),
    () => ({ t: 't1', n: N(`UPDATE t1 p, t2 r SET p.e = p.e + 10, r.x = r.x + 100 WHERE p.id = r.id AND $0`, pred(s1.concat(s2), 1)) }),
    () => ({ t: 't1', n: N(`UPDATE t1 p SET p.a = ${pick(['p.a + 1', 'p.e', 'NULL'])} WHERE $0`, pred(s1, 2)) }),
    () => ({ t: 't1', n: N(`UPDATE t1 p SET p.e = p.e + 1 WHERE $0 ORDER BY p.a, p.id LIMIT ${ri(5)}`, pred(s1, 1)) }),
    
    () => ({ t: 't1', n: N(`DELETE p FROM t1 p ${pick(['JOIN', 'LEFT JOIN'])} t2 r ON p.a = r.a WHERE $0`, pred(s1.concat(s2), 1)) }),
    () => ({ t: 't1', n: N(`DELETE p, r FROM t1 p JOIN t2 r ON p.id = r.id WHERE $0`, pred(s1.concat(s2), 1)) }),
    () => ({ t: 't1', n: N(`DELETE FROM p USING t1 p JOIN t2 r ON p.a = r.x WHERE $0`, pred(s1.concat(s2), 1)) }),
    () => ({ t: 't1', n: N(`DELETE FROM t1 WHERE $0`, pred(colsOf('t1', 't1'), 2)) }),
    () => ({ t: 't1', n: N(`DELETE FROM t1 WHERE $0 ORDER BY e, id DESC LIMIT ${ri(5)}`, pred(colsOf('t1', 't1'), 1)) }),
    () => ({ t: 't1', n: N(`INSERT INTO t1 (id, a, b, c, d, e) SELECT p.id + 1000, p.a, p.b, p.c, p.d, p.e FROM t1 p WHERE $0`, pred(s1, 2)) }),
    () => ({ t: 't1', n: N(`INSERT INTO t1 (id, a, b, c, d, e) SELECT r.id + 2000, r.x, r.s, r.f, NULL, IFNULL(r.a,0) FROM t2 r WHERE $0 ON DUPLICATE KEY UPDATE e = e + 1`, pred(s2, 1)) }),
    () => ({ t: 't2', n: N(`INSERT INTO t2 (id, a, x, s, f) SELECT p.id, p.a, p.e, p.b, p.c FROM t1 p WHERE $0 ON DUPLICATE KEY UPDATE x = VALUES(x), s = VALUES(s)`, pred(s1, 1)) }),
    () => ({ t: 't2', n: N(`REPLACE INTO t2 (id, a, x, s, f) SELECT p.id, p.a, p.e, p.b, p.c FROM t1 p WHERE $0`, pred(s1, 1)) }),
  ])();
  return { q: { raw: q.n }, ordered: false, dml: true };
}

function genMixed() {
  const tys = ['int', 'str', 'dec', 'date', 'dbl', 'dt'];
  const n = 1 + ri(2);
  const ts = [pick(['t1', 't2', 't3']), pick(['t1', 't2', 't3'])].slice(0, n);
  const scope = ts.flatMap((t, i) => colsOf('m' + i, t));
  const word = () => L(pick(['1', '2', '2.0', '1.5', ' 2', '01', '-1', 'a', '', '2abc', '2024-01-01', '2024-02-29 12:00:00', '20240101', 'x']));
  const num = () => L(pick([0, 1, 2, -1, 1.5, 2.25, 20240101, 100]));
  const any = () => pick([() => pick(scope).ref, () => colOf(scope, pick(tys)) || litOf(pick(tys)), word, num, () => litOf(pick(tys))])();
  const cond = () => pick([
    () => N(`($0 ${pick(CMP)} $1)`, pick(scope).ref, any()),
    () => N(`($0 ${pick(CMP)} $1)`, any(), pick(scope).ref),
    () => N('($0 IN ($1, $2))', pick(scope).ref, any(), any()),
    () => N('($0 BETWEEN $1 AND $2)', pick(scope).filter?.ref || pick(scope).ref, word(), word()),
    () => N('($0 + $1 > $2)', any(), any(), num()),
    () => N('(CASE $0 WHEN $1 THEN 1 ELSE 0 END = 1)', pick(scope).ref, any()),
  ])();
  let from = `${ts[0]} m0`;
  if (n === 2) from += ` ${pick(['JOIN', 'LEFT JOIN'])} ${ts[1]} m1 ON m0.${pick(TABLES[ts[0]])[0]} = m1.${pick(TABLES[ts[1]])[0]}`;
  const q = N(`SELECT ${scope.map(c => c.ref).slice(0, 3).join(', ')}, $0 FROM ${from} WHERE $1`, cond(), cond());
  return { q: { raw: q }, ordered: false };
}

// ---------------- wider kinds ----------------
const T1234 = ['t1', 't2', 't3', 't4'];
const VIEWS = {
  v1: [['id', 'int'], ['a', 'int'], ['b', 'str'], ['c', 'dec']],
  v2: [['a', 'int'], ['n', 'int'], ['sx', 'int']],
  v3: [['id', 'int'], ['a', 'int'], ['b', 'str']],
  v4: [['id', 'int'], ['a', 'int'], ['b', 'str'], ['x', 'int'], ['s', 'str']],
};
const colsAny = (al, t) => VIEWS[t] ? VIEWS[t].map(([n, ty]) => ({ ref: `${al}.${n}`, ty, name: n })) : colsOf(al, t);
const keyOf = (t) => VIEWS[t] ? VIEWS[t][0][0] : TABLES[t][0][0];
const ALLTY = ['int', 'str', 'dec', 'date', 'dt', 'dbl', 'uns', 'time', 'year', 'set', 'bin', 'bit', 'flt', 'en'];
// An operand of any type: a column, a literal, or a function whose result type depends on its arguments.
function anyVal(scope, d) {
  const col = () => pick(scope).ref;
  const lit = () => pick([() => litOf(pick(['int', 'str', 'dec', 'date', 'dt', 'time'])), () => L(pick([0, 1, 2, 2024, 20240101, 1.5])), () => L(pick(['1', '2.0', '01', '2024', '12:30:00', '1abc', ' 2', 'a']))])();
  if (d <= 0 || chance(0.4)) return chance(0.7) ? col() : lit();
  const v = () => anyVal(scope, d - 1);
  return pick([
    () => N('COALESCE($0, $1)', v(), v()), () => N('COALESCE($0, $1, $2)', v(), v(), v()),
    () => N('IFNULL($0, $1)', v(), v()), () => N('NULLIF($0, $1)', v(), v()),
    () => N('IF($0, $1, $2)', cond(scope, d - 1), v(), v()),
    () => N('CASE WHEN $0 THEN $1 ELSE $2 END', cond(scope, d - 1), v(), v()),
    () => N('CASE $0 WHEN $1 THEN $2 ELSE $3 END', v(), v(), v(), v()),
    () => N(`${pick(['GREATEST', 'LEAST'])}($0, $1)`, v(), v()),
    () => N('CAST($0 AS CHAR(20))', v()), () => N(`CAST($0 AS ${pick(['SIGNED', 'DECIMAL(10,2)', 'DOUBLE'])})`, col()),
    () => N('DATE_ADD($0, INTERVAL $1 DAY)', expr(scope, 'date', 0), L(pick([-1, 0, 1]))),
    () => N('DATE($0)', expr(scope, 'dt', 0)), () => N('($0 + $1)', v(), v()), () => N('($0 * 1)', v()), () => N('CONCAT($0, $1)', v(), L(pick(['', 'a']))),
    () => N('(-$0)', expr(scope, 'int', 0)), () => expr(scope, pick(['int', 'str', 'dec', 'date']), 1),
    () => N('$0 COLLATE utf8mb4_bin', expr(scope, 'str', 0)),
  ])();
}
// A subquery without outer columns, of one value.
function plainSub(kind) {
  const t = pick(T1234), al = 's' + (++ALIAS), s = colsOf(al, t), c = pick(s).ref;
  if (kind === 'set') return N(`(SELECT ${c} FROM ${t} ${al}${chance(0.5) ? ` WHERE ${pick(s).ref} IS NOT NULL` : ''})`);
  return N(`(SELECT ${pick(['MIN', 'MAX'])}(${c}) FROM ${t} ${al}${chance(0.3) ? ` WHERE ${al}.${TABLES[t][0][0]} < ${ri(6)}` : ''})`);
}
function corrSub(scope, kind) {
  const t = pick(T1234.concat('v1', 'v2', 'v3', 'v4')), al = 's' + (++ALIAS), s = colsAny(al, t), c = pick(s);
  const eqs = s.flatMap(i => scope.filter(o => o.ty === i.ty).map(o => [i.ref, o.ref]));
  const eq = () => { const [i, o] = eqs.length ? pick(eqs) : [pick(s).ref, pick(scope).ref]; return chance(0.5) ? `${i} = ${o}` : `${o} = ${i}`; };
  let w = chance(0.85) ? N(eq()) : N(`${pick(s).ref} ${pick(CMP)} ${pick(scope).ref}`);
  if (chance(0.2)) w = N('$0 AND $1', w, N(eq()));
  if (chance(0.35)) w = N('$0 AND $1', w, cond(chance(0.5) ? s : s.concat(scope), 0));
  // a second level that sees both
  if (subDepth < 1 && chance(0.25)) { subDepth++; w = N('$0 AND $1', w, inSub(s.concat(scope))); subDepth--; }
  if (kind === 'exists') return N(`(SELECT ${pick(['1', '*', c.ref])} FROM ${t} ${al} WHERE $0)`, w);
  if (kind === 'set') {
    const x = ri(8);
    if (x === 0) return N(`(SELECT ${c.ref} FROM ${t} ${al} WHERE $0 UNION ${pick(['', 'ALL '])}SELECT ${c.ref} FROM ${t} ${al} WHERE $1)`, w, N(eq()));
    if (x === 1) return N(`(SELECT ${pick(['MIN', 'MAX', 'COUNT'])}(${c.ref}) FROM ${t} ${al} WHERE $0)`, w);
    if (x === 2) return N(`(SELECT ${pick(['MIN', 'MAX', 'COUNT'])}(${c.ref}) FROM ${t} ${al} WHERE $0 GROUP BY ${pick(s).ref})`, w);
    if (x === 3) return N(`(SELECT DISTINCT ${c.ref} FROM ${t} ${al} WHERE $0)`, w);
    if (x === 4) return N(`(SELECT $0 FROM ${t} ${al} WHERE $1)`, anyVal(s.concat(scope), 1), w);
    return N(`(SELECT ${c.ref} FROM ${t} ${al} WHERE $0)`, w);
  }
  const x = ri(6);
  if (x === 0) return N(`(SELECT ${c.ref} FROM ${t} ${al} WHERE $0 ORDER BY ${s.map(z => z.ref + (chance(0.4) ? ' DESC' : '')).slice(0, 3).join(', ')}, ${c.ref} LIMIT 1)`, w);
  if (x === 1) return N(`(SELECT ${pick(['MIN', 'MAX', 'SUM', 'COUNT'])}($0) FROM ${t} ${al} WHERE $1)`, expr(s.concat(scope), 'int', 1), w);
  if (x === 2) return N(`(SELECT COUNT(DISTINCT ${c.ref}) FROM ${t} ${al} WHERE $0)`, w);
  if (x === 3) return N(`(SELECT MAX(z.q) FROM (SELECT ${c.ref} AS q FROM ${t} ${al} WHERE $0) z)`, w);
  return N(`(SELECT ${pick(['MIN', 'MAX', 'COUNT', 'SUM'])}(${c.ref}) FROM ${t} ${al} WHERE $0)`, w);
}
function inSub(scope) {
  return pick([
    () => N(`${pick(['', 'NOT '])}EXISTS $0`, corrSub(scope, 'exists')),
    () => N(`$0 ${pick(['', 'NOT '])}IN $1`, chance(0.7) ? pick(scope).ref : anyVal(scope, 1), corrSub(scope, 'set')),
    () => N(`$0 ${pick(['', 'NOT '])}IN $1`, chance(0.7) ? pick(scope).ref : anyVal(scope, 1), plainSub('set')),
    () => N(`$0 ${pick(CMP.slice(0, 6))} ${pick(['ANY', 'ALL'])} $1`, chance(0.7) ? pick(scope).ref : anyVal(scope, 1), chance(0.5) ? plainSub('set') : corrSub(scope, 'set')),
    () => N(`$0 ${pick(CMP)} $1`, chance(0.7) ? pick(scope).ref : anyVal(scope, 1), corrSub(scope, 'one')),
    () => N(`$0 ${pick(CMP)} $1`, chance(0.5) ? pick(scope).ref : anyVal(scope, 1), plainSub('one')),
    () => N(`$0 ${pick(['', 'NOT '])}BETWEEN $1 AND $2`, anyVal(scope, 1), plainSub('one'), chance(0.5) ? plainSub('one') : anyVal(scope, 0)),
  ])();
}
let CONDSUB = 0.12;
function cond(scope, d) {
  if (d > 0 && chance(0.3)) return pick([
    () => N('($0 AND $1)', cond(scope, d - 1), cond(scope, d - 1)), () => N('($0 OR $1)', cond(scope, d - 1), cond(scope, d - 1)),
    () => N('($0 XOR $1)', cond(scope, d - 1), cond(scope, d - 1)), () => N('(NOT ($0))', cond(scope, d - 1)),
    () => N(`(($0) IS ${pick(['', 'NOT '])}${pick(['TRUE', 'FALSE', 'UNKNOWN', 'NULL'])})`, cond(scope, d - 1)),
    () => N('(($0) = $1)', cond(scope, d - 1), L(pick([0, 1]))),
  ])();
  const v = () => anyVal(scope, d);
  if (SUBQ_ALLOWED && subDepth < 1 && chance(CONDSUB)) { subDepth++; const r = inSub(scope); subDepth--; return N('($0)', r); }
  return pick([
    () => N(`($0 ${pick(['', 'NOT '])}IN (${Array.from({ length: pick([1, 2, 3, 5]) }, (_, i) => '$' + (i + 1)).join(', ')}))`, v(), v(), v(), v(), v(), v()),
    () => { const ty = pick(['int', 'str', 'dec', 'date', 'dt', 'time']); return N(`($0 ${pick(['', 'NOT '])}IN ($1, $2, $3, $4, $5))`, v(), litOf(ty), litOf(ty), litOf(ty), litOf(ty), litOf(ty)); },
    () => N(`($0 ${pick(['', 'NOT '])}BETWEEN $1 AND $2)`, v(), v(), v()),
    () => { const ty = pick(['int', 'str', 'dec', 'date', 'dt', 'time']); return N(`($0 ${pick(['', 'NOT '])}BETWEEN $1 AND $2)`, v(), litOf(ty), litOf(ty)); },
    () => N(`($0 ${pick(CMP)} $1)`, v(), v()),
    () => N(`($0 IS ${pick(['', 'NOT '])}NULL)`, v()),
    () => N(`($0 ${pick(['', 'NOT '])}LIKE $1)`, v(), L(pick(['a%', '%1%', '2024%', '_', '%', '%:00']))),
    () => N(`($0 ${pick(['', 'NOT '])}REGEXP $1)`, v(), L(pick(['^a', '1', '^2024', '[ab]$']))),
    () => N('$0', v()),
  ])();
}
// The same condition selected and used as the filter.
function genCond() {
  const t = pick(T1234.concat('t4', 'v1', 'v3', 'v4')), s = colsAny('m', t), c = cond(s, 2);
  const w = chance(0.4) ? c : cond(s, 2);
  const how = rnd();
  if (how < 0.15) return { q: { raw: N(`SELECT COUNT(*), COUNT($0), SUM(($0)) FROM ${t} m WHERE $1`, c, w) }, ordered: true };
  if (how < 0.3) return { q: { raw: N(`SELECT ($0) AS g, COUNT(*) FROM ${t} m WHERE $1 GROUP BY g`, c, w) }, ordered: false };
  if (how < 0.4) { const t2 = pick(T1234), s2 = colsOf('n', t2); const both = s.concat(s2); return { q: { raw: N(`SELECT m.${keyOf(t)}, n.${keyOf(t2)}, $0 FROM ${t} m ${pick(['JOIN', 'LEFT JOIN'])} ${t2} n ON $1 WHERE $2`, cond(both, 1), cond(both, 1), cond(both, 1)) }, ordered: false }; }
  return { q: { raw: N(`SELECT m.${keyOf(t)} AS k, $0 AS c FROM ${t} m WHERE $1`, c, w) }, ordered: false };
}
// Correlated subqueries in every clause.
function genNested() {
  const t = pick(T1234.concat('v1', 'v2', 'v3', 'v4')), s = colsAny('m', t), k = `m.${keyOf(t)}`;
  const one = () => corrSub(s, 'one');
  return pick([
    () => ({ q: { raw: N(`SELECT ${k} AS k, $0 AS c FROM ${t} m WHERE $1`, one(), inSub(s)) }, ordered: false }),
    () => ({ q: { raw: N(`SELECT ${k} AS k FROM ${t} m WHERE $0 ${pick(['AND', 'OR'])} $1`, inSub(s), inSub(s)) }, ordered: false }),
    () => ({ q: { raw: N(`SELECT ${k} AS k FROM ${t} m WHERE NOT ($0 ${pick(['AND', 'OR'])} $1)`, inSub(s), cond(s, 1)) }, ordered: false }),
    () => ({ q: { raw: N(`SELECT $0 AS g, COUNT(*) AS n FROM ${t} m GROUP BY g`, one()) }, ordered: false }),
    () => ({ q: { raw: N(`SELECT ${k} AS k, $0 AS c FROM ${t} m ORDER BY c${chance(0.5) ? ' DESC' : ''}, k`, one()) }, ordered: !VIEWS[t] }),
    () => { const t2 = pick(T1234), s2 = colsOf('n', t2); return { q: { raw: N(`SELECT ${k} AS k, n.${keyOf(t2)} AS k2 FROM ${t} m ${pick(['JOIN', 'LEFT JOIN', 'RIGHT JOIN'])} ${t2} n ON ${colOf(s, 'int')} = ${colOf(s2, 'int')} AND $0 WHERE $1`, cond(s.concat(s2), 0), inSub(s.concat(s2))) }, ordered: false }; },
    () => { const t2 = pick(T1234), s2 = colsOf('n', t2); return { q: { raw: N(`SELECT ${k} AS k, n.${keyOf(t2)} AS k2 FROM ${t} m ${pick(['JOIN', 'LEFT JOIN'])} ${t2} n ON ${colOf(s, 'int')} = ${colOf(s2, 'int')} AND $0`, inSub(s.concat(s2))) }, ordered: false }; },
    () => ({ q: { raw: N(`SELECT ${colOf(s, 'int')} AS g, SUM($0) AS n, MAX($1) AS x FROM ${t} m GROUP BY g HAVING $2`, one(), one(), N(`COUNT(*) ${pick(['>', '<', '<>'])} $0`, plainSub('one'))) }, ordered: false }),
    () => ({ q: { raw: N(`WITH c AS (SELECT ${colOf(s, 'int')} AS p, COUNT(*) AS n FROM ${t} m GROUP BY p) SELECT ${k} AS k, (SELECT MAX(c.n) FROM c WHERE c.p = ${colOf(s, 'int')}) AS x FROM ${t} m WHERE ${colOf(s, 'int')} ${pick(['', 'NOT '])}IN (SELECT p FROM c WHERE n ${pick(['>', '='])} ${1 + ri(2)}${chance(0.5) ? ` AND c.p = ${colOf(s, 'int')}` : ''})`) }, ordered: false }),
    () => ({ q: { raw: N(`SELECT ${k} AS k, d.q FROM ${t} m ${pick(['JOIN', 'LEFT JOIN'])} LATERAL (SELECT $0 AS q) d ON ${pick(['TRUE', 'd.q IS NOT NULL', `d.q = ${colOf(s, 'int')}`])}`, one()) }, ordered: false }),
    () => { const cs = [pick(s).ref, pick(s).ref]; const u = pick(T1234), us = colsOf('u', u); const cu = cs.map(c => { const ty = s.find(z => z.ref === c).ty; return colOf(us, ty) || pick(us).ref; }); return { q: { raw: N(`SELECT ${k} AS k FROM ${t} m WHERE (${cs.join(', ')}) ${pick(['', 'NOT '])}IN (SELECT ${cu.join(', ')} FROM ${u} u${chance(0.4) ? ' WHERE $0' : ''})`, cond(us.concat(s), 0)) }, ordered: false }; },
  ])();
}
// Set operations in derived tables, CTEs, subqueries and views.
function genSetNest() {
  const inner = () => { const g = genSetop(); return g.q.raw; };
  const width = (n) => { const m = render(n, null); return (m.match(/AS c\d/g) || []).reduce((a, x) => Math.max(a, +x.slice(4) + 1), 1); };
  const body = inner(), w = width(body);
  const cols = Array.from({ length: w }, (_, i) => 'd.c' + i), scope = cols.map((r, i) => ({ ref: r, ty: pick(['int', 'str', 'dec']) }));
  const prev = SUBQ_ALLOWED; SUBQ_ALLOWED = false;
  const wh = cond(scope, 1); SUBQ_ALLOWED = prev;
  return pick([
    () => ({ q: { raw: N(`SELECT ${cols.join(', ')} FROM ($0) d WHERE $1`, body, wh) }, ordered: false }),
    () => ({ q: { raw: N(`SELECT ${cols[0]} AS g, COUNT(*) FROM ($0) d GROUP BY g`, body) }, ordered: false }),
    () => ({ q: { raw: N(`WITH d AS ($0) SELECT * FROM d WHERE $1 ${pick(['UNION', 'UNION ALL', 'EXCEPT', 'INTERSECT'])} SELECT * FROM d`, body, wh) }, ordered: false }),
    () => { const t = pick(T1234), s = colsOf('m', t); return { q: { raw: N(`SELECT m.${keyOf(t)} AS k FROM ${t} m WHERE ${pick(s).ref} ${pick(['', 'NOT '])}IN (SELECT ${cols[0]} FROM ($0) d)`, body) }, ordered: false }; },
    () => { const t = pick(T1234), s = colsOf('m', t); return { q: { raw: N(`SELECT m.${keyOf(t)} AS k, d.c0 FROM ${t} m ${pick(['LEFT JOIN', 'JOIN'])} ($0) d ON ${pick(s).ref} = d.c0`, body) }, ordered: false }; },
    () => ({ q: { raw: N(`SELECT COUNT(*), COUNT(DISTINCT ${cols[0]}), MIN(${cols[w - 1]}) FROM ($0) d WHERE $1`, body, wh) }, ordered: true }),
  ])();
}
function genRollup() {
  const t = pick(T1234.concat('v1', 'v4')), s = colsAny('m', t);
  const ng = 1 + ri(3), gs = Array.from({ length: ng }, () => chance(0.8) ? pick(s).ref : render(anyVal(s, 1), null)).filter((g, i, a) => a.indexOf(g) === i);
  const num = colOf(s, 'int');
  const agg = () => pick(['COUNT(*)', `SUM(${num})`, `COUNT(DISTINCT ${pick(s).ref})`, `MIN(${pick(s).ref})`, `MAX(${pick(s).ref})`, `AVG(${num})`]);
  const sel = gs.map((g, i) => `${g} AS g${i}`).concat([`${agg()} AS a0`, `${agg()} AS a1`], gs.map((g, i) => `GROUPING(${g}) AS r${i}`));
  const having = chance(0.6) ? ' HAVING ' + pick([`GROUPING(${pick(gs)}) = ${ri(2)}`, `COUNT(*) > ${ri(3)}`, `g0 IS ${pick(['', 'NOT '])}NULL`, `a0 ${pick(['>', '<=', '<>'])} ${ri(3)}`, `${gs[0]} IS NULL`, `SUM(${num}) > ${ri(5)} OR g0 IS NULL`, `NOT (a1 IS NULL)`, `r0 = 1 OR a0 > 1`]) : '';
  const order = chance(0.4) ? ' ORDER BY ' + sel.map((_, i) => (i + 1) + (chance(0.3) ? ' DESC' : '')).join(', ') + (chance(0.4) ? ` LIMIT ${1 + ri(6)}` : '') : '';
  return { q: { raw: N(`SELECT ${sel.join(', ')} FROM ${t} m${chance(0.4) ? ' WHERE $0' : ''} GROUP BY ${gs.join(', ')} WITH ROLLUP${having}${order}`, cond(s, 0)) }, ordered: !!order };
}
function genFrame() {
  const t = pick(T1234.concat('v1', 'v3')), s = colsAny('m', t), k = `m.${keyOf(t)}`;
  const uniq = t === 'v3' ? [k, 'm.a', 'm.b'] : [k];
  const frame = (o) => {
    const isDate = o && ['date', 'dt'].includes(o.ty), isNum = o && ['int', 'dec', 'dbl', 'flt', 'uns', 'year'].includes(o.ty);
    const range = (isDate || isNum) && chance(0.5);
    const off = () => range ? (isDate ? `INTERVAL ${ri(3)} ${pick(['DAY', 'MONTH', 'YEAR', 'HOUR'])}` : String(pick([0, 1, 2, 1.5, 10]))) : String(ri(4));
    const pts = [() => ['UNBOUNDED PRECEDING', 0], () => [off() + ' PRECEDING', 1], () => ['CURRENT ROW', 2], () => [off() + ' FOLLOWING', 3], () => ['UNBOUNDED FOLLOWING', 4]];
    let a = pick(pts.slice(0, 4))(), b = pick(pts.slice(1))(); if (a[1] > b[1]) [a, b] = [b, a];
    if (a[1] === 4) a = ['CURRENT ROW', 2]; if (b[1] === 0) b = ['CURRENT ROW', 2];
    return ` ${range ? 'RANGE' : 'ROWS'} BETWEEN ${a[0]} AND ${b[0]}`;
  };
  const items = uniq.map((u, i) => `${u} AS u${i}`);
  for (let i = 0; i < 1 + ri(3); i++) {
    const o = pick(s), part = chance(0.5) ? `PARTITION BY ${chance(0.8) ? pick(s).ref : render(anyVal(s, 1), null)} ` : '';
    const num = colOf(s, pick(['int', 'dec', 'dbl', 'uns', 'flt'])) || colOf(s, 'int');
    const peers = `ORDER BY ${o.ref}${chance(0.4) ? ' DESC' : ''}`, total = `${peers}, ${uniq.join(', ')}`;
    const f = frame(o), isRange = f.startsWith(' RANGE');
    items.push(pick([
      () => `${pick(['SUM', 'AVG', 'COUNT', 'MIN', 'MAX'])}(${num}) OVER (${part}${isRange ? peers : total}${f})`,
      () => `${pick(['MIN', 'MAX', 'COUNT'])}(${pick(s).ref}) OVER (${part}${isRange ? peers : total}${f})`,
      () => `${pick(['FIRST_VALUE', 'LAST_VALUE'])}(${pick(s).ref}) OVER (${part}${total}${isRange ? '' : f})`,
      () => `NTH_VALUE(${pick(s).ref}, ${1 + ri(3)}) OVER (${part}${total}${isRange ? '' : f})`,
      () => `NTILE(${1 + ri(4)}) OVER (${part}${total})`,
      () => `${pick(['RANK', 'DENSE_RANK', 'CUME_DIST', 'PERCENT_RANK'])}() OVER (${part}${peers})`,
      () => `${pick(['LAG', 'LEAD'])}(${pick(s).ref}, ${ri(3)}) OVER (${part}${total})`,
      () => `${pick(['STDDEV_POP', 'VAR_SAMP', 'BIT_OR', 'BIT_XOR', 'BIT_AND'])}(${colOf(s, 'int')}) OVER (${part}${isRange ? peers : total}${f})`,
      () => `SUM(${num}) OVER w + ROW_NUMBER() OVER (w ${uniq.length > 1 ? 'ROWS UNBOUNDED PRECEDING' : ''})`,
    ])() + ` AS w${i}`);
  }
  const named = items.some(i => i.includes('OVER w')) ? ` WINDOW w AS (PARTITION BY ${pick(s).ref} ORDER BY ${uniq.join(', ')})` : '';
  const where = chance(0.4) ? ' WHERE $0' : '', w = cond(s, 0);
  const x = ri(5);
  if (x === 0) return { q: { raw: N(`SELECT * FROM (SELECT ${items.join(', ')} FROM ${t} m${where}${named}) d WHERE d.w0 ${pick(['>', '=', '<>', '<'])} ${ri(4)}`, w) }, ordered: false };
  if (x === 1) { const g = pick(s).ref, n = colOf(s, 'int'); return { q: { raw: N(`SELECT ${g} AS g, COUNT(*) AS n, SUM(COUNT(*)) OVER (ORDER BY COUNT(*) ${pick(['RANGE', 'RANGE'])} BETWEEN ${ri(3)} PRECEDING AND CURRENT ROW) AS w0, RANK() OVER (ORDER BY MAX(${n})) AS w1 FROM ${t} m${where} GROUP BY ${g}${chance(0.4) ? ' HAVING COUNT(*) > 1' : ''}`, w) }, ordered: false }; }
  return { q: { raw: N(`SELECT ${items.join(', ')} FROM ${t} m${where}${named} ORDER BY ${uniq.map((_, i) => 'u' + i).join(', ')}`, w) }, ordered: uniq.length === 1 };
}
function genDmlSub() {
  const s1 = colsOf('p', 't1'), s2 = colsOf('r', 't2'), s3 = colsOf('w', 't3');
  // MySQL does not read the table it changes in a subquery (1093), and reads it fine through a derived table.
  const sub = (scope, kind) => { const save = ALIAS; for (;;) { const n = corrSub(scope, kind), txt = render(n, null); if (!/\bt1\b|\bv\d\b/.test(txt)) return n; ALIAS = save; } };
  const cnd = (scope) => { for (;;) { const n = chance(0.5) ? cond(scope, 1) : N(`${pick(['', 'NOT '])}EXISTS $0`, sub(scope, 'exists')), txt = render(n, null); if (!/\bt1\b|\bv\d\b/.test(txt)) return n; } };
  const inS = (scope) => N(`${pick(scope).ref} ${pick(['', 'NOT '])}IN $0`, sub(scope, 'set'));
  const n = pick([
    () => N('UPDATE t1 p SET p.a = $0 WHERE $1', sub(s1, 'one'), cnd(s1)),
    () => N('UPDATE t1 p SET p.b = $0, p.e = p.e + 1 WHERE $1', sub(s1, 'one'), inS(s1)),
    () => N(`UPDATE t1 p SET p.c = (SELECT COUNT(*) FROM t2 z WHERE z.a = p.a), p.a = p.a + 1 WHERE $0 ORDER BY p.id LIMIT ${1 + ri(5)}`, cnd(s1)),
    () => N('DELETE FROM p USING t1 p WHERE $0', inS(s1)),
    () => N('DELETE p FROM t1 p WHERE $0 AND $1', cnd(s1), inS(s1)),
    () => N(`UPDATE t1 p ${pick(['JOIN', 'LEFT JOIN'])} (SELECT a, MAX(x) AS mx, COUNT(*) AS n FROM t2 GROUP BY a) d ON p.a = d.a SET p.e = IFNULL(d.n, 50), p.c = d.mx WHERE $0`, cnd(s1)),
    () => N(`UPDATE t1 p ${pick(['JOIN', 'LEFT JOIN'])} t3 w ON p.a = w.k SET p.b = w.b, p.d = w.h, p.c = w.g WHERE $0`, cnd(s1.concat(s3))),
    () => N(`UPDATE t1 p LEFT JOIN t2 r ON p.id = r.id SET p.a = r.x, r.x = p.e WHERE $0`, cnd(s1.concat(s2))),
    () => N(`DELETE p FROM t1 p LEFT JOIN t2 r ON p.a = r.a LEFT JOIN t3 w ON w.a = r.x WHERE $0`, cnd(s1.concat(s2, s3))),
    () => N(`DELETE p, r FROM t1 p RIGHT JOIN t2 r ON p.a = r.a WHERE $0`, cnd(s1.concat(s2))),
    () => N(`DELETE p FROM t1 p JOIN (SELECT a FROM t2 WHERE x > ${ri(4)} ${pick(['UNION', 'UNION ALL', 'EXCEPT', 'INTERSECT'])} SELECT a FROM t3) d ON p.a = d.a`),
    () => N(`DELETE FROM t1 WHERE a ${pick(['', 'NOT '])}IN (SELECT q.a FROM (SELECT a FROM t1 WHERE e > ${ri(3)}) q)`),
    () => N(`INSERT INTO t1 (id, a, b, e) SELECT 5000 + ROW_NUMBER() OVER (ORDER BY d.a, d.b), d.a, d.b, 1 FROM (SELECT a, b FROM t3 ${pick(['UNION', 'UNION ALL'])} SELECT x, s FROM t2) d`),
    () => N(`INSERT INTO t1 (id, a, e) SELECT p.id, (SELECT MAX(z.x) FROM t2 z WHERE z.a = p.a), p.e FROM t1 p WHERE $0 ON DUPLICATE KEY UPDATE a = VALUES(a), e = t1.e + 1`, cnd(s1)),
    () => N(`UPDATE v1 m SET m.a = ${pick(['m.a + 1', 'm.id', 'NULL'])} WHERE $0`, (() => { const s = colsAny('m', 'v1'); return N('$0', cnd(s)); })()),
    () => N('DELETE m FROM v1 m WHERE $0', cnd(colsAny('m', 'v1'))),
  ])();
  return { q: { raw: n }, ordered: false, dml: true };
}
const GENS = { cond: genCond, nested: genNested, setnest: genSetNest, rollup: genRollup, frame: genFrame, dmlsub: genDmlSub, mixed: genMixed, simple: () => genSimple(2), join: () => genSimple(3), group: genGroup, window: genWindow, setop: genSetop, sub: genSub, derived: genDerived, rcte: genRcte, dml: genDml, natural: genNatural };

// ---------------- execution ----------------
const norm = (v) => v === null || v === undefined ? null : Buffer.isBuffer(v) ? v.toString('utf8') : typeof v === 'object' ? JSON.stringify(v) : String(v);
const isNum = (s) => /^-?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(s);
async function exec(c, sql, params) {
  try {
    const p = params ? c.execute({ sql, rowsAsArray: true }, params) : c.query({ sql, rowsAsArray: true });
    let timer;
    const [r, f] = await Promise.race([p, new Promise((_, j) => { timer = setTimeout(() => j(Object.assign(new Error('TIMEOUT'), { errno: -1 })), 6000); })]).finally(() => clearTimeout(timer));
    if (Array.isArray(r)) return { rows: r.map(x => x.map(norm)), meta: (f || []).map(x => [x.columnType, x.characterSet]) };
    return { ok: r.affectedRows };
  } catch (e) { return { errno: e.errno ?? e.code, msg: e.message }; }
}
// returns null if same, else class string
function compare(m, r, ordered) {
  if (m.errno !== undefined || r.errno !== undefined) {
    if (r.errno === -1 && m.errno !== -1) return 'TIMEOUT';
    if (m.errno === -1) return null;
    if (m.errno !== undefined && r.errno !== undefined) return null; // both error
    return m.errno !== undefined ? `MYSQL_ERR_ONLY ${m.errno}` : `RUSTSQL_ERR ${r.errno}`;
  }
  if (m.ok !== undefined || r.ok !== undefined) return m.ok === r.ok ? null : 'AFFECTED';
  if (m.rows.length !== r.rows.length) return 'ROWCOUNT';
  let a = m.rows.map(x => JSON.stringify(x)), b = r.rows.map(x => JSON.stringify(x));
  if (!ordered) { a.sort(); b.sort(); }
  if (a.join('\n') === b.join('\n')) return null;
  // numeric-tolerant comparison
  const canon = (rows) => {
    const out = rows.map(x => x.map(v => v !== null && isNum(v) ? 'n:' + Number(Number(v).toPrecision(11)) : v)).map(x => JSON.stringify(x));
    if (!ordered) out.sort();
    return out.join('\n');
  };
  if (canon(m.rows) === canon(r.rows)) return 'FORMAT';
  // values equal under a case-insensitive collation: either server may print any of them
  {
    const fold = (rows) => { const l = rows.map(x => JSON.stringify(x).toLowerCase()); if (!ordered) l.sort(); return l.join('\n'); };
    if (fold(m.rows) === fold(r.rows)) return 'CASE';
  }
  {
    const x = m.rows.slice(), y = r.rows.slice();
    if (!ordered) { const key = (row) => JSON.stringify(row.map(v => v !== null && isNum(v) ? Number(v).toFixed(2) : v)); x.sort((p, q) => key(p) < key(q) ? -1 : 1); y.sort((p, q) => key(p) < key(q) ? -1 : 1); }
    const close = x.every((row, i) => row.length === y[i].length && row.every((v, j) => { const w = y[i][j]; if (v === w) return true; if (v === null || w === null || !isNum(v) || !isNum(w)) return false; const dec = (v.split('.')[1] || '').length; return Math.abs(Number(v) - Number(w)) <= 0.51 * Math.pow(10, -dec) && (dec > 0 || Number(v) === Number(w)); }));
    if (close) return 'AVGPREC';
  }
  if (ordered) { const x = m.rows.map(q => JSON.stringify(q)).sort().join('\n'), y = r.rows.map(q => JSON.stringify(q)).sort().join('\n'); if (x === y) return 'ORDER'; }
  return 'VALUES';
}

// MySQL's semi-join gives wrong rows for some outer joins, so its sessions run without it (--semijoin keeps it).
async function connect(cfg, db) {
  const c = await mysql.createConnection({ ...cfg, database: db, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true, connectTimeout: 60000 });
  if (cfg === MY && !args.includes('--semijoin')) await c.query("SET SESSION optimizer_switch = 'semijoin=off'");
  return c;
}
const MY = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '', charset: 'utf8mb4_bin' };
const RS = { host: '127.0.0.1', port: PORT, user: 'app', password: 'auditpass', charset: 'utf8mb4_bin' };

async function setup(sch, names) {
  const conns = {};
  const adminM = await connect(MY), adminR = await connect(RS);
  const mk = async (key, cfg, admin, db, withIdx) => {
    await admin.query(`DROP DATABASE IF EXISTS ${db}`);
    await admin.query(`CREATE DATABASE ${db} COLLATE utf8mb4_0900_ai_ci`);
    const c = await connect(cfg, db);
    for (const s of ddl(sch, withIdx)) await c.query(s);
    conns[key] = c;
  };
  await mk('my', MY, adminM, names.my, true);
  await mk('ni', RS, adminR, names.ni, false);
  await mk('ix', RS, adminR, names.ix, true);
  await mk('an', RS, adminR, names.an, true);
  for (const t of Object.keys(TABLES)) await conns.an.query(`ANALYZE TABLE ${t}`);
  // tiny memory session on the analyzed db
  const sp = await connect(RS, names.an);
  await sp.query('SET SESSION sort_buffer_size = 32768, tmp_table_size = 1024, max_heap_table_size = 1024');
  conns.sp = sp;
  conns.adminM = adminM; conns.adminR = adminR; conns.names = names;
  return conns;
}
async function teardown(conns) {
  await conns.adminM.query(`DROP DATABASE IF EXISTS ${conns.names.my}`);
  for (const k of ['ni', 'ix', 'an']) await conns.adminR.query(`DROP DATABASE IF EXISTS ${conns.names[k]}`);
  for (const k of ['my', 'ni', 'ix', 'an', 'sp', 'adminM', 'adminR']) conns[k].destroy();
}

module.exports = { render, sqlLit, ddl, exec, compare, connect, setup, teardown, MY, RS, TABLES };

if (require.main === module) (async () => {
  const stats = {};
  const out = fs.createWriteStream(OUT);
  let total = 0, mism = 0;
  const names = { my: `positions_f${PORT}_${SEED}`, ni: `positions_ni${SEED}`, ix: `positions_ix${SEED}`, an: `positions_an${SEED}` };
  for (let round = 0; round < ROUNDS; round++) {
    S = ((SEED * 1000003 + round * 7919) >>> 0); ALIAS = 0;
    const sch = genData(); BIG = sch.big;
    let conns = await setup(sch, names);
    const roundSeed = S;
    for (let qi = 0; qi < NQ; qi++) {
      S = ((SEED * 1000003 + round * 7919 + (qi + 1) * 104729) >>> 0);
      const kind = pick(KINDS);
      SUBQ_ALLOWED = true; subDepth = 0;
      let g;
      try { g = GENS[kind](); } catch (e) { console.log('gen fail', kind, e.message); continue; }
      let node = toNode(g.q);
      let sql = render(node, null);
      if (g.fixStar) sql = sql.replace('SELECT * AS null', 'SELECT *');
      total++;
      stats[kind] ??= { n: 0, bothErr: 0, mism: 0 };
      stats[kind].n++;
      const report = (variant, cls, m, r, extra) => {
        mism++; stats[kind].mism++;
        out.write(JSON.stringify({ round, qi, kind, variant, cls, sql, m: m.rows ? m.rows.slice(0, 8) : m, mn: m.rows?.length, r: r.rows ? r.rows.slice(0, 8) : r, rn: r.rows?.length, node, ordered: g.ordered, dml: g.dml, fixStar: g.fixStar, sch, ...extra }) + '\n');
      };
      if (g.dml) {
        const tabs = ['t1', 't2'];
        const res = {};
        const outcomes = {};
        for (const k of ['my', 'ni', 'ix', 'an']) {
          const c = conns[k];
          await c.query('BEGIN');
          res[k] = await exec(c, sql);
          outcomes[k] = [];
          for (const t of tabs) outcomes[k].push(await exec(c, `SELECT * FROM ${t} ORDER BY id`));
          await c.query('ROLLBACK');
        }
        if (res.my.errno !== undefined) { stats[kind].bothErr++; }
        for (const k of ['ni', 'ix', 'an']) {
          let cls = compare(res.my, res[k], false);
          if (cls) { report(k, 'DML_' + cls, res.my, res[k]); break; }
          for (let i = 0; i < 2; i++) { cls = compare(outcomes.my[i], outcomes[k][i], true); if (cls) { report(k, 'DML_STATE_' + cls, outcomes.my[i], outcomes[k][i], { table: tabs[i], affected: [res.my, res[k]] }); break; } }
          if (cls) break;
        }
        continue;
      }
      const m = await exec(conns.my, sql);
      if (m.errno !== undefined) stats[kind].bothErr++;
      let found = false;
      let base = null;
      for (const v of ['ni', 'ix', 'an', 'sp']) {
        const r = await exec(conns[v], sql);
        if (r.errno === -1) { try { conns[v].destroy(); } catch {} try { conns[v] = await connect(RS, names[v === 'sp' ? 'an' : v]); } catch (e) { console.log('reconnect failed after timeout', sql.slice(0, 1500)); process.exit(3); } }
        const cls = compare(m, r, g.ordered);
        if (v === 'ni') { base = r; if (cls) { report(v, cls, m, r); found = true; } }
        else {
          const x = compare(base, r, g.ordered);
          const errx = (base.errno === undefined) !== (r.errno === undefined);
          if (x || errx) { report('X-' + v, x || 'ERRDIFF', base, r, { vsMysql: cls }); found = true; break; }
        }
      }
      const doPrep = chance(0.35);
      if (!found && PREP && doPrep) {
        const params = [];
        let psql = render(node, params);
        if (g.fixStar) psql = psql.replace('SELECT * AS null', 'SELECT *');
        if (params.length) {
          const pm = await exec(conns.my, psql, params);
          if (pm.errno === undefined) {
            for (const [v, label] of [['ix', 'prep1'], ['ix', 'prep2'], ['an', 'prep-an']]) {
              const r = await exec(conns[v], psql, params);
              const cls = compare(pm, r, g.ordered);
              if (cls) { report(label, cls, pm, r, { psql, params }); break; }
            }
            // same statement, different params (plan cache re-bind)
            const p2 = params.map(p => typeof p === 'number' ? pick([-1, 0, 1, 2, 3]) : (/^\d{4}-/.test(p) ? pick(['2024-01-01', '2024-02-29']) : (/^-?\d+\.\d+$/.test(p) ? pick(['1.00', '2.50']) : pick(['a', 'b', '5', '']))));
            const pm2 = await exec(conns.my, psql, p2);
            if (pm2.errno === undefined) {
              const r = await exec(conns.ix, psql, p2);
              const cls = compare(pm2, r, g.ordered);
              if (cls) report('prep-rebind', cls, pm2, r, { psql, params: p2 });
            }
          }
        }
      }
    }
    await teardown(conns);
  }
  out.end();
  console.log(JSON.stringify({ seed: SEED, total, mism, stats }));
})().catch(e => { console.error(e); process.exit(2); });
