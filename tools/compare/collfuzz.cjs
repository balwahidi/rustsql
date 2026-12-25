// Differential fuzzer: RustSQL indexed table vs RustSQL unindexed copy vs MySQL indexed table.
// node collfuzz.cjs <seed> <collation> [--port 34150] [--rounds N] [--stop-on N]
const mysql = require('mysql2/promise');
const args = process.argv.slice(2);
const seed = +args[0] || 1;
const COLL = args[1] || 'utf8mb4_0900_ai_ci';
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const PORT = +opt('--port', 34150);
const ROUNDS = +opt('--rounds', 15);
const QPR = +opt('--queries', 80);
let st = seed * 2654435761 >>> 0 || 7;
const rnd = () => { st ^= st << 13; st >>>= 0; st ^= st >>> 17; st ^= st << 5; st >>>= 0; return st / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];

const STR = ['', 'a', 'A', 'b', 'ab', 'AB', 'aB', 'abc', 'abd', 'ß', 'ss', 'SS', 'aß', 'ass', 'é', 'e', 'E', 'É', 'ée', 'ee', '😀', '😀a', 'a😀', 'a ', 'a  ', 'ab ', ' a', 'z', 'zz', '1', '10', '2', 'a%', 'a_', 'İ', 'i', 'ǅ', 'ﬁ', 'fi', 'Ab c',
  '-', '[', '_a', '`', 'a-b', 'ø', 'o', 'æ', 'ae', 'œ', 'ł', 'ı', 'Ж', 'ж', 'жи', 'Ω', 'ω', 'ς', 'σ', '가', '각', '가나', '\u1100\u1161', '日', '日本', 'カ', 'か', 'ｶ', '\uF900', '㌀', '½', 'ﷺ', '\u0301', 'e\u0301', 'a\u0000', '\u200B', '𠀀', '\uFFFD', '\u{1F1E6}'];
const esc = (s) => s === null ? 'NULL' : "'" + s.replace(/\\/g, '\\\\').replace(/'/g, "''") + "'";
const genS = () => rnd() < 0.12 ? null : (rnd() < 0.8 ? pick(STR) : pick(STR) + pick(STR));
const genN = () => rnd() < 0.12 ? null : ri(12) - 3;
const genD = () => rnd() < 0.12 ? null : ((ri(400) - 100) / (rnd() < 0.5 ? 4 : 100)).toFixed(2);
const genDT = () => rnd() < 0.12 ? null : `2024-0${1 + ri(3)}-${10 + ri(4)} ${10 + ri(3)}:00:0${ri(3)}`;

const isCi = /_ci$/.test(COLL);
const cols = `id INT PRIMARY KEY, s VARCHAR(20) COLLATE ${COLL}, u VARCHAR(20) COLLATE ${COLL}, c CHAR(6) COLLATE ${COLL}, n INT, d DECIMAL(10,2), dt DATETIME, t TEXT COLLATE ${COLL}, vb VARBINARY(20)`;
const gens = `, gs VARCHAR(40) COLLATE ${COLL} GENERATED ALWAYS AS (CONCAT(s,'-',n)) STORED, vn INT AS (n*2+1) VIRTUAL, vs VARCHAR(20) COLLATE ${COLL} AS (LEFT(s,2)) VIRTUAL`;
const INDEXES = [
  'KEY i_sp (s(2))', 'KEY i_u (u)', 'KEY i_c (c)', 'KEY i_cp (c(2))', 'KEY i_tp (t(1))', 'KEY i_lower ((LOWER(s)))', 'KEY i_np ((n+1))',
  'KEY i_gs (gs)', 'KEY i_vn (vn)', 'KEY i_vs (vs)', 'KEY i_nd (n,d)', 'KEY i_d (d)', 'KEY i_dt (dt)', 'KEY i_vb (vb(2))',
  'KEY i_sn (s(3), n)', 'KEY i_ns (n, s(1))', 'KEY i_un (u, n)', 'KEY i_date ((CAST(dt AS DATE)))', 'KEY i_len ((CHAR_LENGTH(s)))', 'KEY i_left ((LEFT(u,2)))',
  'KEY i_n_expr (n, (d*2))', 'KEY i_coal ((COALESCE(u,s)))', 'KEY i_dd ((CAST(dt AS DATE)), n)',
];
// random subset of indexes per seed
const chosen = INDEXES.filter(() => rnd() < 0.55);
const uniq = [];
if (rnd() < 0.5) uniq.push(pick(['UNIQUE KEY uq_u (u)', 'UNIQUE KEY uq_up (u(2))', 'UNIQUE KEY uq_fn ((LOWER(u)))', 'UNIQUE KEY uq_c (c)', 'UNIQUE KEY uq_gs (gs)', 'UNIQUE KEY uq_un (u(1), n)', 'UNIQUE KEY uq_vn (vn, u(1))']));

const norm = (v) => v === null ? null : Buffer.isBuffer(v) ? 'x' + v.toString('hex') : String(v);
const COLS = ['s', 'u', 'c', 'n', 'd', 'dt', 't', 'vb'];
const genVal = (col) => {
  if (col === 's' || col === 'u' || col === 't') return esc(genS());
  if (col === 'c') { const v = genS(); return esc(v === null ? null : [...v].slice(0, 6).join('')); }
  if (col === 'n') return genN() ?? 'NULL';
  if (col === 'd') return genD() ?? 'NULL';
  if (col === 'dt') return esc(genDT());
  if (col === 'vb') { const v = genS(); return v === null ? 'NULL' : "x'" + Buffer.from(v).subarray(0, 20).toString('hex') + "'"; }
};

function genDML(tb) {
  const k = ri(100);
  const row = () => `(${ri(40)},${COLS.map(genVal).join(',')})`;
  const list = `(id,${COLS.join(',')})`;
  if (k < 30) return `INSERT INTO ${tb} ${list} VALUES ${row()}`;
  if (k < 38) return `INSERT IGNORE INTO ${tb} ${list} VALUES ${row()},${row()},${row()}`;
  if (k < 48) return `REPLACE INTO ${tb} ${list} VALUES ${row()}`;
  if (k < 60) { const c = pick(COLS); const c2 = pick(COLS); return `INSERT INTO ${tb} ${list} VALUES ${row()} ON DUPLICATE KEY UPDATE ${c}=${genVal(c)}, ${c2}=VALUES(${c2})`; }
  if (k < 80) { const c = pick(COLS); return `UPDATE ${tb} SET ${c}=${genVal(c)} WHERE ${genWhere(1)}`; }
  if (k < 83) return `UPDATE ${tb} SET id=id+100 WHERE ${genWhere(1)} ORDER BY id DESC LIMIT 2`;
  return `DELETE FROM ${tb} WHERE ${genWhere(2)}`;
}

const EXPRS = [
  ['s', 's'], ['u', 's'], ['c', 's'], ['t', 's'], ['gs', 's'], ['vs', 's'],
  ['LOWER(s)', 's'], ['LEFT(u,2)', 's'], ['COALESCE(u,s)', 's'],
  ['n', 'n'], ['vn', 'n'], ['n+1', 'n'], ['CHAR_LENGTH(s)', 'n'], ['d', 'd'], ['d*2', 'd'], ['dt', 'dt'], ['CAST(dt AS DATE)', 'date'], ['vb', 'vb'], ['id', 'n'],
];
function lit(ty) {
  if (ty === 's') { const r = rnd(); if (r < 0.03) return 'NULL'; if (process.env.NUMSTR && r < 0.08) return String(ri(5)); let v = rnd() < 0.85 ? pick(STR) : pick(STR) + pick(STR); if (rnd() < 0.05) v += '-' + ri(4); return esc(v); }
  if (ty === 'n') { const r = rnd(); if (r < 0.08) return "'" + ri(6) + "'"; if (r < 0.14) return (ri(8) + 0.5).toString(); if (r < 0.17) return 'NULL'; return String(ri(16) - 4); }
  if (ty === 'd') { return rnd() < 0.2 ? ((ri(400) - 100) / 1000).toFixed(3) : (genD() ?? 'NULL'); }
  if (ty === 'dt') return esc(rnd() < 0.3 ? `2024-0${1 + ri(3)}-${10 + ri(4)}` : genDT());
  if (ty === 'date') return esc(rnd() < 0.2 ? genDT() : `2024-0${1 + ri(3)}-${10 + ri(4)}`);
  if (ty === 'vb') return "x'" + Buffer.from(pick(STR)).toString('hex') + "'";
}
function atom(prefix) {
  const [e, ty] = pick(EXPRS);
  const x = prefix && /^[a-z]+$/.test(e) ? prefix + e : e;
  const k = ri(100);
  if (k < 30) return `${x} = ${lit(ty)}`;
  if (k < 45) return `${x} IN (${Array.from({ length: 1 + ri(5) }, () => lit(ty)).join(',')})`;
  if (k < 58) return `${x} ${pick(['<', '<=', '>', '>='])} ${lit(ty)}`;
  if (k < 66) return `${x} BETWEEN ${lit(ty)} AND ${lit(ty)}`;
  if (k < 72) return `${x} IS ${rnd() < 0.5 ? 'NOT ' : ''}NULL`;
  if (k < 86 && (ty === 's' || ty === 'vb')) { let p = pick(STR).replace(/[%_]/g, '\\$&'); p += pick(['%', '%', '_', '', '%a']); return `${x} LIKE ${esc(p)}`; }
  if (k < 90) return `${x} <=> ${lit(ty)}`;
  if (k < 95) return `${lit(ty)} = ${x}`;
  return `${x} ${pick(['<', '>='])} ${lit(ty)} AND ${x} ${pick(['>', '<='])} ${lit(ty)}`;
}
function genWhere(depth, prefix) {
  if (depth <= 0 || rnd() < 0.5) return atom(prefix);
  return `${genWhere(depth - 1, prefix)} ${rnd() < 0.82 ? 'AND' : 'OR'} ${atom(prefix)}`;
}

const SEL = ['*', 'id', 'id, s', 'id, u', 'id, c', 'id, n', 'id, n, d', 'id, dt', 'id, gs', 'id, vn', 'id, vs', 'id, vb', 'n', 'u', 's', 'c', 'd', 'vn', 'COUNT(*)', 'COUNT(u)', 'MIN(s), MAX(s)', 'MIN(n), MAX(n)', 'MIN(u), MAX(u)', 'DISTINCT s', 'DISTINCT n', 'DISTINCT u', 'DISTINCT LOWER(s)'];
const ORD = ['id', 's', 'u', 'c', 'n', 'd', 'dt', 'vn', 'gs', 'vs', 'LOWER(s)', 'n+1', 'CAST(dt AS DATE)', 'CHAR_LENGTH(s)', 'LEFT(u,2)', 't', 'vb'];

function genQuery(tb) {
  const k = ri(100);
  if (k < 14) {
    // join on prefix / functional keys
    const on = pick(['a.s = b.s', 'a.u = b.u', 'a.s = b.u', 'a.n = b.n', 'a.vn = b.n', 'a.c = b.c', 'a.c = b.s', 'LOWER(a.s) = LOWER(b.s)', 'LOWER(b.s) = a.u', 'b.n+1 = a.n', 'a.gs = b.gs', 'a.t = b.t', 'a.n = b.n AND a.d = b.d', 'CAST(a.dt AS DATE) = CAST(b.dt AS DATE)', 'a.vs = b.vs', 'b.vb = a.vb', 'a.u = b.u AND a.n = b.n', 'a.s = b.vs']);
    const lj = rnd() < 0.3 ? 'LEFT JOIN' : 'JOIN';
    const w = rnd() < 0.6 ? ` WHERE ${genWhere(1, 'a.')}` : '';
    return `SELECT a.id, b.id FROM ${tb}a a ${lj} ${tb}b b ON ${on}${w} ORDER BY a.id, b.id`.replace(new RegExp(`${tb}[ab] `, 'g'), tb + ' ');
  }
  const sel = pick(SEL);
  const w = rnd() < 0.92 ? ` WHERE ${genWhere(2)}` : '';
  let q = `SELECT ${sel} FROM ${tb}${w}`;
  const agg = /COUNT|MIN|MAX/.test(sel);
  if (!agg && /DISTINCT/.test(sel)) return q;
  if (!agg && rnd() < 0.6) {
    const o = pick(ORD);
    const dir = rnd() < 0.3 ? ' DESC' : '';
    const lim = rnd() < 0.5 ? ` LIMIT ${1 + ri(6)}${rnd() < 0.3 ? ' OFFSET ' + ri(3) : ''}` : '';
    const sec = rnd() < 0.15 ? `, ${pick(ORD)}` : '';
    q += ` ORDER BY ${o}${dir}${sec}, id${rnd() < 0.15 ? ' DESC' : ''}${lim}`;
    // sometimes no id tiebreak (order of ties then checked only as multiset per key)
  }
  return q;
}

async function main() {
  const rcfg = { host: '127.0.0.1', port: PORT, user: 'app', password: 'auditpass' };
  const mcfg = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' };
  const db = `index_fz_${seed}_${COLL.replace(/\W/g, '')}_${process.pid}`;
  const conns = [];
  for (const cfg of [rcfg, mcfg]) {
    const c = await mysql.createConnection({ ...cfg, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
    await c.query('CREATE DATABASE ' + db);
    await c.query('USE ' + db);
    await c.query("SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci");
    conns.push(c);
  }
  const [R, M] = conns;
  const run = async (c, sql) => {
    try {
      const [r] = await c.query({ sql, rowsAsArray: true, timeout: 8000 });
      if (Array.isArray(r)) return { rows: r.map((x) => x.map(norm)) };
      return { affected: r.affectedRows };
    } catch (e) { return { errno: e.errno ?? e.code, msg: e.message }; }
  };
  const key = (o, ordered) => {
    if (o.errno !== undefined) return 'E' + o.errno;
    if (o.rows) { const a = o.rows.map((x) => JSON.stringify(x)); if (!ordered) a.sort(); return a.join('\n'); }
    return 'A' + o.affected;
  };
  const show = (o) => o.errno !== undefined ? `ERR ${o.errno} ${o.msg}` : o.rows ? JSON.stringify(o.rows).slice(0, 400) + ` (${o.rows.length})` : 'affected=' + o.affected;
  const log = [];
  const all = [...chosen, ...uniq];
  let ddl = `CREATE TABLE ti (${cols}${gens}${all.length ? ', ' + all.join(', ') : ''})`;
  const a = await run(R, ddl), b = await run(M, ddl);
  log.push(ddl + ';');
  if (a.errno !== undefined || b.errno !== undefined) {
    console.log('DDL diff/err:', ddl, show(a), show(b));
    if (a.errno !== undefined || b.errno !== undefined) { for (const c of conns) { await c.query('DROP DATABASE ' + db); await c.end(); } return; }
  }
  const tnDDL = `CREATE TABLE tn (${cols}${gens})`;
  await run(R, tnDDL); await run(M, tnDDL);
  const findings = new Map();
  let nq = 0;
  const report = (kind, sql, x, y, extra) => {
    const sig = kind;
    findings.set(sig, (findings.get(sig) || 0) + 1);
    if (process.env.ONLYIDX && !/indexed/i.test(kind)) return;
    if (findings.get(sig) <= +opt('--show', 4)) console.log(`\n### ${kind} seed=${seed} coll=${COLL}\n  ${sql}\n  A: ${show(x)}\n  B: ${show(y)}${extra ? '\n  ' + extra : ''}`);
  };
  const resync = async () => {
    const dump = await run(R, `SELECT id,${COLS.map((c) => c === 'vb' ? 'HEX(vb)' : c).join(',')} FROM ti`);
    await run(M, 'DELETE FROM ti');
    for (const r of dump.rows) await run(M, `INSERT INTO ti (id,${COLS.join(',')}) VALUES (${r.map((v, k) => v === null ? 'NULL' : COLS[k - 1] === 'vb' ? "x'" + v + "'" : esc(v)).join(',')})`);
  };
  for (let round = 0; round < ROUNDS; round++) {
    const ndml = 3 + ri(12);
    for (let i = 0; i < ndml; i++) {
      const q = genDML('ti');
      log.push(q + ';');
      const wm = q.match(/^(?:UPDATE ti SET .*? WHERE |DELETE FROM ti WHERE )(.*?)(?: ORDER BY .*)?$/);
      if (wm) {
        await run(R, 'DELETE FROM tn'); await run(R, `INSERT INTO tn (id,${COLS.join(',')}) SELECT id,${COLS.join(',')} FROM ti`);
        const p = await run(R, `SELECT id FROM ti WHERE ${wm[1]}`), pn = await run(R, `SELECT id FROM tn WHERE ${wm[1]}`);
        if (key(p) !== key(pn)) report('DMLPRED indexed-vs-unindexed', q, p, pn, 'indexes: ' + all.join(', '));
      }
      const x = await run(R, q), y = await run(M, q);
      if (key(x) !== key(y)) {
        report('DML rustsql-vs-mysql', q, x, y, 'indexes: ' + all.join(', '));
        await resync();
      }
    }
    if (rnd() < 0.2) {
      const q = pick(['ALTER TABLE ti ADD COLUMN extra{r} INT DEFAULT 3', 'ALTER TABLE ti MODIFY u VARCHAR(30) COLLATE ' + COLL, 'ALTER TABLE ti ADD KEY ik{r} (u(1))', 'ALTER TABLE ti ADD KEY ik{r} ((LOWER(u)))', 'ALTER TABLE ti MODIFY n BIGINT', 'ALTER TABLE ti ENGINE=InnoDB', 'ALTER TABLE ti ADD COLUMN gx{r} VARCHAR(40) AS (CONCAT(u,s)) STORED, ADD KEY igx{r} (gx{r}(2))', 'ALTER TABLE ti ADD KEY ik{r} (s(1), u(2))']).replace(/\{r\}/g, round);
      log.push(q + ';');
      const x = await run(R, q), y = await run(M, q);
      if ((x.errno !== undefined) !== (y.errno !== undefined)) report('DDL rustsql-vs-mysql', q, x, y);
    }
    // copy into unindexed table
    await run(R, 'DELETE FROM tn'); await run(M, 'DELETE FROM tn');
    for (const c of [R, M]) {
      const r = await run(c, `INSERT INTO tn (id,${COLS.join(',')}) SELECT id,${COLS.join(',')} FROM ti`);
      if (r.errno !== undefined) report('COPY error', 'copy', r, r);
    }
    const s1 = await run(R, 'SELECT id,s,u,c,n,d,dt,t,HEX(vb),gs,vn,vs FROM ti ORDER BY id');
    const s2 = await run(M, 'SELECT id,s,u,c,n,d,dt,t,HEX(vb),gs,vn,vs FROM ti ORDER BY id');
    if (key(s1, true) !== key(s2, true)) {
      const A = new Set((s1.rows || []).map((r) => JSON.stringify(r))), B = new Set((s2.rows || []).map((r) => JSON.stringify(r)));
      report('STATE rustsql-vs-mysql', 'rows only-in-A / only-in-B', { rows: [...A].filter((r) => !B.has(r)).map((r) => JSON.parse(r)) }, { rows: [...B].filter((r) => !A.has(r)).map((r) => JSON.parse(r)) }, 'indexes: ' + all.join(', '));
      await resync();
    }
    for (let i = 0; i < QPR; i++) {
      const saved = st;
      const q = genQuery('ti');
      const qn = q.replace(/\bti\b/g, 'tn');
      nq++;
      const x = await run(R, q), y = await run(R, qn);
      const ordered = / ORDER BY /.test(q);
      const m = await run(M, q);
      if (key(x, ordered) !== key(y, ordered)) {
        const mn = await run(M, qn);
        const verdict = key(m, ordered) === key(x, ordered) ? 'mysql agrees with INDEXED' : key(m, ordered) === key(y, ordered) ? 'mysql agrees with UNINDEXED' : 'mysql agrees with neither';
        const ex = await run(R, 'EXPLAIN ' + q);
        report('INDEXED-vs-UNINDEXED', q, x, y, verdict + ' | M: ' + show(m) + ' | plan: ' + show(ex) + ' | indexes: ' + all.join(', '));
        log.push('-- DIVERGE', q + ';');
      } else if (key(x, ordered) !== key(m, ordered)) {
        const mn = await run(M, qn);
        report(key(m, ordered) !== key(mn, ordered) ? 'MYSQL indexed!=unindexed' : 'BOTH rustsql differ from mysql', q, x, m);
      }
    }
  }
  console.log(`seed=${seed} coll=${COLL} queries=${nq} summary=${JSON.stringify([...findings])}`);
  if (findings.size) require('fs').writeFileSync(require('path').join(__dirname, `fuzz_${seed}_${COLL}.log.sql`), log.join('\n'));
  for (const c of conns) { await c.query('DROP DATABASE ' + db); await c.end(); }
}
main().catch((e) => { console.error(e); process.exit(2); });
