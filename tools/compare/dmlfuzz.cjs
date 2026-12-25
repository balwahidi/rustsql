// Random writes: INSERT, REPLACE, ON DUPLICATE KEY UPDATE, UPDATE and DELETE (one and several tables,
// IGNORE, ORDER BY with LIMIT) on tables with unique keys, foreign keys, CHECK, generated columns and
// triggers, in and out of transactions. After every statement it compares the error number, the affected
// and the changed rows, the last insert id and the whole contents of all tables on both servers.
//
//   node dmlfuzz.cjs --port 34100 --seed 1 [--rounds 20] [--statements 150] [--stop 5] [--loose]
//
// A round has its own random tables and ends at the first difference, which is then reduced to the
// fewest statements that still show it and printed. Where both servers refuse a statement with another
// error, or only the count of changed rows or the insert id differs, it is counted under `minor`, with
// one example of each printed at the end, and the round goes on. The order in which a statement without ORDER BY
// meets the rows is not defined, and decides which row an error, IGNORE or a trigger sees first. Such
// differences are counted as `loose` and shown only with --loose; the round goes on with new tables.
const mysql = require('mysql2/promise');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const SEED = +opt('--seed', 1), ROUNDS = +opt('--rounds', 20), COUNT = +opt('--statements', 150);
const STOP = +opt('--stop', 5), SHOW_LOOSE = args.includes('--loose');
const DB = `dml_${opt('--port', 34100)}_${SEED}`;
const MY = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' };
const RS = { host: '127.0.0.1', port: +opt('--port', 34100), user: 'app', password: 'auditpass' };

let S = SEED >>> 0;
const rnd = () => { S = (S + 0x6D2B79F5) >>> 0; let t = S; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const chance = (p) => rnd() < p;
const some = (a, n) => { const l = a.slice(), out = []; while (l.length && out.length < n) out.push(l.splice(ri(l.length), 1)[0]); return out; };

// ---------------- tables ----------------
// Every column: how a value for it is written, by kind. `bad` values do not fit the column.
const VALUES = {
  id: () => String(1 + ri(14)),
  int: () => pick(['0', '1', '2', '3', '4', '5', '7', '10', '-1', '-3', 'NULL']),
  str: () => pick(["'a'", "'A'", "'b'", "'ab'", "'B'", "'c'", "''", "'a '", "'zz'", "'5'", 'NULL']),
  dec: () => pick(['0', '1.5', '2.25', '-1.005', '3', '9.99', '10', 'NULL']),
  date: () => pick(["'2024-01-01'", "'2024-02-29'", "'2023-12-31'", "'2024-03-15'", 'NULL']),
  en: () => pick(["'x'", "'y'", "'z'", 'NULL']),
};
const BAD = {
  id: () => pick([...(AUTO ? ['NULL'] : []), "'x'", '99999999999']),
  int: () => pick(["'abc'", "'12x'", '99999999999', '2.5', "'3'"]),
  str: () => pick(["'too long for it'", '12', '1.50']),
  dec: () => pick(['99999.5', "'x'", '1.23456', '1e2']),
  date: () => "'2024-02-30'",
  en: () => pick(["'w'", '2', '0', "''"]),
};
// Differences that are decided and known, and so left out: there is no date 0000-00-00, which MySQL
// stores for a bad date with IGNORE or without a strict mode; utf8mb4_bin does not pad with spaces; and
// how many values of AUTO_INCREMENT a failed or ignored row uses up (rounds with `AUTO` may show it).
let BIN = false, AUTO = false, FK_OFF = false;
let T; // the tables of the round: name -> { cols: [[name, kind]], gen: [names], unique: [names], parent }

function schema() {
  const coll = pick(['utf8mb4_0900_ai_ci', 'utf8mb4_0900_ai_ci', 'utf8mb4_general_ci', 'utf8mb4_0900_as_cs', 'utf8mb4_bin']);
  const action = () => pick(['', 'RESTRICT', 'NO ACTION', 'CASCADE', 'CASCADE', 'SET NULL']);
  const refs = () => { const d = action(), u = action(); return (d && ` ON DELETE ${d}`) + (u && ` ON UPDATE ${u}`); };
  BIN = coll === 'utf8mb4_bin';
  AUTO = chance(0.25);
  FK_OFF = chance(0.1);
  const nn = (kind) => chance(0.2) ? pick([kind === 'date' ? '' : ' NOT NULL', { int: ' NOT NULL DEFAULT 3', str: " NOT NULL DEFAULT 'd'", dec: ' NOT NULL DEFAULT 1.10', date: ' ', en: " NOT NULL DEFAULT 'y'" }[kind]]) : chance(0.2) ? { int: ' DEFAULT 4', str: " DEFAULT 'e'", dec: ' DEFAULT 2', date: " DEFAULT '2021-01-01'", en: " DEFAULT 'x'" }[kind] : '';
  const sql = [];
  T = {};

  // p: the parent, with a unique text key
  {
    const parts = [`id INT PRIMARY KEY${chance(0.3) ? ' AUTO_INCREMENT' : ''}`, `code VARCHAR(6)${chance(0.3) ? ' NOT NULL' : ''}`, `n INT${nn('int')}`, `d DECIMAL(5,2)${nn('dec')}`];
    const unique = ['id', 'code'];
    parts.push('UNIQUE KEY pc (code)');
    if (chance(0.4)) { parts.push('UNIQUE KEY pn (n)'); unique.push('n'); } else if (chance(0.5)) parts.push('KEY pn (n)');
    if (chance(0.4)) parts.push(`CONSTRAINT p_ck CHECK (${pick(['n < 10', 'd >= 0 OR n IS NULL', "code <> 'zz'", 'n + id < 20'])})`);
    sql.push(`CREATE TABLE p (${parts.join(', ')}) COLLATE ${coll}`);
    T.p = { cols: [['id', 'id'], ['code', 'str'], ['n', 'int'], ['d', 'dec']], gen: [], unique };
  }
  // c: the child, with generated columns
  {
    const parts = ['id INT PRIMARY KEY AUTO_INCREMENT', 'pid INT', 'pcode VARCHAR(6)', `v INT${nn('int')}`, `s VARCHAR(6)${nn('str')}`, `dt DATE${nn('date')}`, `e ENUM('x','y','z')${nn('en')}`];
    const cols = [['id', 'id'], ['pid', 'int'], ['pcode', 'str'], ['v', 'int'], ['s', 'str'], ['dt', 'date'], ['e', 'en']];
    const gen = [], unique = ['id'];
    if (chance(0.6)) { parts.push(`g INT AS (${pick(['v * 2', 'v + pid', 'IFNULL(v, 0) + 1', 'v DIV 2'])}) ${pick(['STORED', 'VIRTUAL'])}`); gen.push('g'); }
    if (chance(0.4)) { parts.push(`gs VARCHAR(20) AS (${pick(["CONCAT(s, '-', v)", 'UPPER(s)', "IFNULL(s, 'none')", 'LEFT(s, 1)'])}) ${pick(['STORED', 'VIRTUAL'])}`); gen.push('gs'); }
    if (chance(0.4)) { const u = pick([['v', 's'], ['s'], ['pid', 'v'], ['dt', 'e']]); parts.push(`UNIQUE KEY cu (${u.join(', ')})`); unique.push(...u); }
    for (const g of gen) if (chance(0.5)) { const u = chance(0.5); parts.push(`${u ? 'UNIQUE ' : ''}KEY k${g} (${g})`); if (u) unique.push(g, 'v', 's', 'pid'); }
    if (chance(0.3)) parts.push('KEY kv (v)');
    if (chance(0.3)) parts.push(`CONSTRAINT c_ck CHECK (${pick(['v <> 7', "s IS NULL OR s <> 'zz'", 'v < 10 OR pid IS NULL', "dt > '2023-12-31'", ...(gen.includes('g') ? ['g < 15'] : [])])})`);
    if (chance(0.75)) parts.push(`CONSTRAINT c_p FOREIGN KEY (pid) REFERENCES p (id)${refs()}`);
    if (chance(0.35)) parts.push(`CONSTRAINT c_pc FOREIGN KEY (pcode) REFERENCES p (code)${refs()}`);
    sql.push(`CREATE TABLE c (${parts.join(', ')}) COLLATE ${coll}`);
    T.c = { cols, gen, unique };
  }
  // r: a tree that refers to itself; q: a key of two columns, below c
  {
    const parts = ['id INT PRIMARY KEY', 'up INT', `w INT${nn('int')}`, `t VARCHAR(6)${nn('str')}`, 'KEY ru (up)'];
    const unique = ['id'];
    if (chance(0.4)) { parts.push('UNIQUE KEY rw (w)'); unique.push('w'); }
    if (chance(0.7)) parts.push(`CONSTRAINT r_r FOREIGN KEY (up) REFERENCES r (id)${pick(['', ' ON DELETE CASCADE', ' ON DELETE SET NULL', ' ON DELETE CASCADE ON UPDATE CASCADE'])}`);
    sql.push(`CREATE TABLE r (${parts.join(', ')}) COLLATE ${coll}`);
    T.r = { cols: [['id', 'id'], ['up', 'int'], ['w', 'int'], ['t', 'str']], gen: [], unique };
  }
  {
    const parts = ['a INT NOT NULL', 'b VARCHAR(6) NOT NULL', `x INT${nn('int')}`, `y DECIMAL(5,2)${nn('dec')}`, 'PRIMARY KEY (a, b)'];
    const unique = ['a', 'b'];
    if (chance(0.3)) { parts.push('UNIQUE KEY qx (x)'); unique.push('x'); }
    if (chance(0.5)) parts.push(`CONSTRAINT q_c FOREIGN KEY (a) REFERENCES c (id)${refs().replace(/SET NULL/g, 'CASCADE')}`);
    sql.push(`CREATE TABLE q (${parts.join(', ')}) COLLATE ${coll}`);
    T.q = { cols: [['a', 'id'], ['b', 'str'], ['x', 'int'], ['y', 'dec']], gen: [], unique };
  }
  sql.push('CREATE TABLE log (n INT AUTO_INCREMENT PRIMARY KEY, txt VARCHAR(200))');

  // triggers
  const keyText = { p: (r) => `${r}.id, '/', IFNULL(${r}.code, '-'), '/', IFNULL(${r}.n, '-')`, c: (r) => `${r}.id, '/', IFNULL(${r}.v, '-'), '/', IFNULL(${r}.s, '-')`, r: (r) => `${r}.id, '/', IFNULL(${r}.up, '-')`, q: (r) => `${r}.a, '/', ${r}.b, '/', IFNULL(${r}.x, '-')` };
  const num = { p: 'n', c: 'v', r: 'w', q: 'x' };
  for (const t of Object.keys(T)) for (const event of ['INSERT', 'UPDATE', 'DELETE']) for (const time of ['BEFORE', 'AFTER']) {
    if (!chance(0.16)) continue;
    const row = event === 'DELETE' ? 'OLD' : 'NEW', body = [];
    if (chance(0.7)) body.push(`INSERT INTO log (txt) VALUES (CONCAT('${time[0]}${event[0]} ${t} ', ${event === 'UPDATE' ? keyText[t]('OLD') + ", '>', " : ''}${keyText[t](row)}))`);
    if (time === 'BEFORE' && row === 'NEW' && chance(0.6)) body.push(`SET NEW.${num[t]} = ${pick([`NEW.${num[t]} + 1`, `IFNULL(NEW.${num[t]}, 6)`, `LEAST(NEW.${num[t]}, 5)`, ...(event === 'UPDATE' ? [`OLD.${num[t]}`] : [])])}`);
    if (chance(0.25)) body.push(`IF ${row}.${num[t]} = ${pick([3, 5, 7])} THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'no'; END IF`);
    if (chance(0.25)) { const o = pick(Object.keys(T).filter((x) => x !== t && !(t === 'p' && x === 'c'))); body.push(`UPDATE ${o} SET ${num[o]} = ${num[o]} + 1 WHERE ${o === 'q' ? 'a' : 'id'} = ${row}.${t === 'q' ? 'a' : 'id'}`); }
    if (body.length) sql.push(`CREATE TRIGGER ${t}_${time[0]}${event[0]} ${time} ${event} ON ${t} FOR EACH ROW BEGIN ${body.join('; ')}; END`);
  }
  if (chance(0.3)) { sql.push(`CREATE VIEW vc AS SELECT id, pid, v, s FROM c${chance(0.6) ? ` WHERE v < 6${pick(['', ' WITH CHECK OPTION'])}` : ''}`); T.vc = { cols: [['id', 'id'], ['pid', 'int'], ['v', 'int'], ['s', 'str']], gen: [], unique: T.c.unique, view: true }; }
  for (const [t, d] of Object.entries(T)) {
    if (d.view) continue;
    // one at a time, so that a row that breaks a rule leaves the others in place
    for (let i = 0, n = ri(9); i < n; i++) sql.push(`INSERT IGNORE INTO ${t} (${d.cols.map((c) => c[0]).join(', ')}) VALUES (${d.cols.map(([, k]) => value(k, 0)).join(', ')})`);
  }
  return sql;
}

// ---------------- statements ----------------
const value = (kind, bad = 0.04) => kind === 'str' && BIN ? VALUES.str().replace("'a '", "'ab'") : chance(bad) && kind !== 'date' ? BAD[kind]() : VALUES[kind]();
const keyOf = (t) => t === 'q' ? ['a', 'b'] : ['id'];
const base = (t) => t === 'vc' ? 'c' : t;
const readable = (t) => T[t].cols.concat(T[t].gen.map((g) => [g, g === 'g' ? 'int' : 'str']));
const colOf = (t, kind) => { const l = readable(t).filter(([, k]) => k === kind || (kind === 'int' && k === 'id') || (kind === 'id' && k === 'int')); return l.length ? pick(l)[0] : null; };

/// An expression of a kind over the columns of `from` ([[alias, table]]); an alias may be ''.
function expr(kind, from) {
  const src = pick(from), c = colOf(src[1], kind), ref = c && (src[0] ? `${src[0]}.${c}` : c);
  if (!ref || chance(0.35)) return value(kind);
  switch (kind) {
    case 'id': case 'int': return pick([ref, `${ref} + 1`, `${ref} - 1`, `${ref} * 2`, `IFNULL(${ref}, 2)`, `-${ref}`, `${ref} + ${1 + ri(5)}`, `IF(${ref} > 2, 1, ${ref})`]);
    case 'str': return pick([ref, `CONCAT(${ref}, 'a')`, `UPPER(${ref})`, `LEFT(${ref}, 1)`, `NULLIF(${ref}, 'a')`]);
    case 'dec': return pick([ref, `${ref} + 0.5`, `${ref} * 1.1`, `ROUND(${ref})`]);
    case 'date': return pick([ref, `${ref} + INTERVAL 1 DAY`, `LAST_DAY(${ref})`]);
    default: return ref;
  }
}
function condition(from, depth = 1) {
  if (depth && chance(0.3)) return `(${condition(from, 0)} ${pick(['AND', 'OR'])} ${condition(from, 0)})`;
  const src = pick(from), [c, kind] = pick(readable(src[1])), ref = src[0] ? `${src[0]}.${c}` : c;
  const v = () => value(kind, 0);
  return pick([
    () => `${ref} = ${v()}`, () => `${ref} ${pick(['<', '>', '<=', '>=', '<>'])} ${v()}`, () => `${ref} IS ${pick(['', 'NOT '])}NULL`,
    () => `${ref} IN (${v()}, ${v()}, ${v()})`, () => `${ref} BETWEEN ${v()} AND ${v()}`, () => `NOT (${ref} <=> ${v()})`,
    () => { const k = pick(keyOf(src[1])); return `${src[0] ? src[0] + '.' : ''}${k} ${pick(['=', '>', '<'])} ${k === 'b' ? VALUES.str() : VALUES.id()}`; },
  ])();
}
/// A subquery that does not read `target`, which MySQL refuses (1093).
function subquery(kind, target, outer) {
  const others = ['p', 'c', 'r', 'q'].filter((t) => t !== base(target) && colOf(t, kind));
  const t = pick(others.length ? others : ['p']), c = colOf(t, kind);
  if (!c) return { one: value(kind), set: `(SELECT ${value(kind)} FROM ${t} z)` };
  const where = chance(0.5) ? ` WHERE ${condition([['z', t]], 0)}` : outer && chance(0.5) ? ` WHERE z.${keyOf(t)[0]} = ${outer}` : '';
  return { one: `(SELECT ${pick(['MIN', 'MAX'])}(z.${c}) FROM ${t} z${where})`, set: `(SELECT z.${c} FROM ${t} z${where})` };
}
const orderByKey = (t, a = '') => ` ORDER BY ${keyOf(t).map((k) => a + k + pick(['', ' DESC'])).join(', ')}`;
function assignments(t, from, n, alias) {
  const cols = T[t].cols.filter(([c]) => chance(0.8) || !keyOf(t).includes(c));
  return some(cols, n).map(([c, kind]) => {
    const e = chance(0.08) ? 'DEFAULT' : chance(0.1) ? subquery(kind, t).one : expr(kind, from);
    return { c, sql: `${alias ? alias + '.' : ''}${c} = ${e}` };
  });
}

// `loose`: which rows the statement meets first can decide its result.
function insertStatement(replace) {
  const t = pick(['p', 'c', 'c', 'r', 'q', ...(T.vc ? ['vc'] : [])]), d = T[t];
  const cols = chance(0.4) ? d.cols : d.cols.filter(([c]) => (keyOf(t).includes(c) ? chance((t === 'c' || t === 'vc') && AUTO ? 0.6 : 0.99) : chance(0.7)));
  if (!cols.length) cols.push(d.cols[0]);
  const names = cols.map((c) => c[0]);
  const verb = (replace ? 'REPLACE' : 'INSERT' + (chance(0.3) ? ' IGNORE' : '')) + ' INTO ' + t;
  let sql, from = [['', t]], update = !replace && chance(0.35), loose = false;
  const style = ri(10);
  if (style < 6) {
    const rows = Array.from({ length: pick([1, 1, 2, 3, 5]) }, () => `(${cols.map(([c, k], i) => chance(0.04) && (AUTO || c !== 'id') ? 'DEFAULT' : i && chance(0.05) ? expr(k, [['', t]]) : chance(0.04) ? subquery(k, t).one : value(k)).join(', ')})`);
    sql = `${verb} (${names.join(', ')}) VALUES ${rows.join(', ')}`;
    if (update && chance(0.4)) { sql += ' AS new'; from = [[t, t], ['new', t]]; }
  } else if (style < 9) {
    const o = pick(['p', 'c', 'r', 'q']);
    sql = `${verb} (${names.join(', ')}) SELECT ${cols.map(([, k]) => expr(k, [['z', o]])).join(', ')} FROM ${o} z${chance(0.6) ? ` WHERE ${condition([['z', o]])}` : ''}${orderByKey(o, 'z.')}${chance(0.3) ? ` LIMIT ${1 + ri(4)}` : ''}`;
    if (update) from = [[t, t], ['z', o]].filter(([, x], i) => i === 0 || x !== base(t));
  } else {
    const set = cols.map(([c, k]) => `${c} = ${value(k)}`);
    sql = `${verb} SET ${set.join(', ')}`;
  }
  if (update) {
    const own = T[t].cols.map((c) => c[0]);
    const list = assignments(t, from[0][0] ? from : [['', t]], 1 + ri(2), '').map((a) => chance(0.35) && !sql.includes(' AS new') ? `${a.c} = VALUES(${pick(own.filter((c) => T[t].cols.find((x) => x[0] === c)[1] === T[t].cols.find((x) => x[0] === a.c)[1]))})` : a.sql);
    if (T[t].cols[0][0] === 'id' && chance(0.1)) list.push('id = LAST_INSERT_ID(id)');
    if (from[1] && from[1][0] === 'z') for (let i = 0; i < list.length; i++) list[i] = list[i].replace(/^(\w+) =/, `${t}.$1 =`);
    sql += ` ON DUPLICATE KEY UPDATE ${list.join(', ')}`;
  }
  return { sql, loose };
}
function updateStatement() {
  const ignore = chance(0.25) ? ' IGNORE' : '';
  if (chance(0.7)) {
    const t = pick(['p', 'c', 'c', 'r', 'q', ...(T.vc ? ['vc'] : [])]);
    const set = assignments(t, [['', t]], 1 + ri(3), '');
    let sql = `UPDATE${ignore} ${t} SET ${set.map((a) => a.sql).join(', ')}`;
    if (chance(0.8)) sql += ` WHERE ${chance(0.2) ? (() => { const [c, k] = pick(readable(t)); return `${c} ${pick(['IN', 'IN', 'NOT IN'])} ${subquery(k, t).set}`; })() : condition([['', t]])}`;
    const ordered = chance(0.7);
    if (ordered) { sql += orderByKey(t); if (chance(0.4)) sql += ` LIMIT ${ri(5)}`; }
    return { sql, loose: !ordered };
  }
  const [t, o] = some(['p', 'c', 'r', 'q'], 2), from = [['a1', t], ['a2', o]];
  const set = assignments(t, from, 1 + ri(2), 'a1').concat(chance(0.4) ? assignments(o, from, 1, 'a2') : []);
  return { sql: `UPDATE${ignore} ${t} a1 ${pick(['JOIN', 'JOIN', 'LEFT JOIN'])} ${o} a2 ON a1.${colOf(t, 'int')} = a2.${colOf(o, 'int')} SET ${set.map((a) => a.sql).join(', ')}${chance(0.6) ? ` WHERE ${condition(from)}` : ''}`, loose: true };
}
function deleteStatement() {
  const ignore = chance(0.25) ? ' IGNORE' : '';
  if (chance(0.7)) {
    const t = pick(['p', 'c', 'r', 'q', ...(T.vc ? ['vc'] : [])]), ordered = chance(0.7);
    let sql = `DELETE${ignore} FROM ${t} WHERE ${chance(0.2) ? (() => { const [c, k] = pick(readable(t)); return `${c} ${pick(['IN', 'NOT IN'])} ${subquery(k, t).set}`; })() : condition([['', t]])}`;
    if (ordered) { sql += orderByKey(t); if (chance(0.6)) sql += ` LIMIT ${ri(4)}`; }
    // When a cascade removes a row that is still to come, MySQL ends the statement there, silently.
    return { sql, loose: !ordered || t === 'r' };
  }
  const [t, o] = some(['p', 'c', 'r', 'q'], 2), from = [['a1', t], ['a2', o]];
  return { sql: `DELETE${ignore} ${pick(['a1', 'a1, a2', 'a2'])} FROM ${t} a1 ${pick(['JOIN', 'JOIN', 'LEFT JOIN'])} ${o} a2 ON a1.${colOf(t, 'int')} = a2.${colOf(o, 'int')} WHERE ${condition(from)}`, loose: true };
}
let open = false;
function statement() {
  if (chance(0.06)) {
    if (!open) { open = true; return { sql: 'START TRANSACTION' }; }
    const s = pick(['COMMIT', 'ROLLBACK', 'SAVEPOINT a', 'ROLLBACK TO a', 'ROLLBACK TO a']);
    if (s === 'COMMIT' || s === 'ROLLBACK') open = false;
    return { sql: s };
  }
  if (FK_OFF && chance(0.04)) return { sql: `SET foreign_key_checks = ${pick([0, 1, 1])}` };
  const n = ri(20);
  return n < 8 ? insertStatement(false) : n < 11 ? insertStatement(true) : n < 17 ? updateStatement() : deleteStatement();
}

// ---------------- running ----------------
const text = (v) => v === null || v === undefined ? null : Buffer.isBuffer(v) ? v.toString('hex') : String(v);
async function run(c, sql) {
  let timer;
  try {
    const limit = new Promise((_, no) => { timer = setTimeout(() => no(Object.assign(new Error('no answer'), { errno: 'TIMEOUT' })), 15000); });
    const [r] = await Promise.race([c.query({ sql, rowsAsArray: true }), limit]);
    if (Array.isArray(r)) return { rows: r.map((x) => x.map(text)) };
    return { affected: r.affectedRows, changed: r.changedRows, id: String(r.insertId), warnings: r.warningStatus };
  } catch (e) { return { errno: e.errno ?? e.code, msg: e.message }; } finally { clearTimeout(timer); }
}
async function open2(cfg) {
  const c = await mysql.createConnection({ ...cfg, charset: 'utf8mb4_bin', dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
  c.on('error', () => {});
  await c.query(`DROP DATABASE IF EXISTS ${DB}`);
  await c.query(`CREATE DATABASE ${DB}`);
  await c.query(`USE ${DB}`);
  return c;
}
async function contents(c, tables) {
  const all = await Promise.all(tables.map((t) => run(c, t === 'log' ? 'SELECT txt FROM log ORDER BY n' : `SELECT * FROM ${t} ORDER BY ${keyOf(t).join(', ')}`)));
  return Object.fromEntries(tables.map((t, i) => [t, all[i]]));
}
/// Runs one statement on both and says what differs: null or [class, MySQL's, RustSQL's].
async function step(cs, sql, tables) {
  const [m, r] = await Promise.all(cs.map((c) => run(c, sql)));
  let found = null, minor = null;
  if (m.errno !== undefined && r.errno !== undefined && r.errno !== 'TIMEOUT') { if (m.errno !== r.errno) minor = [`ERROR ${m.errno} / ${r.errno}`, m, r]; }
  else if (m.errno !== r.errno) found = [`ERROR ${m.errno ?? 'none'} / ${r.errno ?? 'none'}`, m, r];
  else if (m.errno === undefined && !m.rows) {
    if (m.affected !== r.affected) found = ['AFFECTED', m, r];
    for (const k of ['changed', 'id']) if (!found && !minor && m[k] !== r[k]) minor = [k.toUpperCase(), m, r];
  }
  const [a, b] = await Promise.all(cs.map((c) => contents(c, tables)));
  for (const t of tables) {
    if (JSON.stringify(a[t]) === JSON.stringify(b[t])) continue;
    if (t === 'log' && JSON.stringify(a[t].rows?.map(String).sort()) === JSON.stringify(b[t].rows?.map(String).sort())) { found ??= ['LOG ORDER', a[t], b[t]]; continue; }
    found = [`CONTENTS ${t}${found ? ' and ' + found[0] : ''}`, { ...m, rows: a[t].rows ?? a[t] }, { ...r, rows: b[t].rows ?? b[t] }];
    break;
  }
  return { found, minor, m, r };
}
async function replay(statements, tables) {
  const cs = await Promise.all([open2(MY), open2(RS)]);
  try {
    for (const c of cs) await c.query("SET NAMES utf8mb4 COLLATE utf8mb4_bin");
    let last = null;
    for (let i = 0; i < statements.length; i++) {
      const { found } = await step(cs, statements[i], tables.filter((t) => statements.slice(0, i + 1).some((s) => s.startsWith(`CREATE TABLE ${t} `))));
      if (found) return { at: i, found };
    }
    return last;
  } finally { for (const c of cs) c.destroy(); }
}
const kindOf = (f) => f[0].replace(/ and .*/, '');
/// Leaves out statements, then parts of the last ones, while the same kind of difference remains.
async function reduce(statements, first) {
  let list = statements.slice(), kept = first;
  const same = async (l) => {
    const names = l.map((s) => /^CREATE TABLE (\w+)/.exec(s)?.[1]).filter(Boolean);
    let x;
    try { x = await replay(l, names); } catch { return null; }
    return x && kindOf(x.found) === kindOf(first) ? x : null;
  };
  const until = Date.now() + 40000;
  for (let size = Math.ceil(list.length / 2); size >= 1; size = size === 1 ? 0 : Math.ceil(size / 2)) {
    for (let i = list.length - 1 - size; i > -size && Date.now() < until; i -= size) {
      const from = Math.max(0, i), l = list.slice(0, from).concat(list.slice(i + size));
      const x = await same(l);
      if (x) { list = l.slice(0, x.at + 1); kept = x.found; i = Math.min(i, list.length); }
    }
  }
  return { list, found: kept };
}
const shown = (x) => JSON.stringify(x).slice(0, 700);

/// Whether the rows are the same but for the first column, and that is one that generates numbers.
function onlyIdsDiffer(found, history) {
  const t = /^CONTENTS (\w)$/.exec(found?.[0] ?? '')?.[1];
  if (!t || !history.some((h) => h.startsWith(`CREATE TABLE ${t} `) && h.includes('AUTO_INCREMENT'))) return false;
  const rest = (o) => JSON.stringify(o.rows?.map?.((row) => String(row.slice(1))).sort());
  return rest(found[1]) === rest(found[2]);
}

/// Whether MySQL counts more rows for an upsert with the same result: it counts a NULL assigned to a
/// NULL as a change if the column has a default, and an assignment that a trigger takes back.
function onlyCountsMore(found, sql) {
  return found?.[0] === 'AFFECTED' && found[1].affected > found[2].affected && /ON DUPLICATE KEY UPDATE/.test(sql);
}
async function main() {
  const minors = {};
  const stats = { seed: SEED, statements: 0, errors: 0, differences: 0, loose: 0 };
  for (let round = 0; round < ROUNDS && stats.differences < STOP; round++) {
    S = (SEED * 1000003 + round * 7919) >>> 0;
    open = false;
    const mode = pick(['STRICT_ALL_TABLES', 'STRICT_ALL_TABLES', 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO', '']);
    const history = [`SET sql_mode = '${mode}'`, ...schema()];
    const tables = ['p', 'c', 'r', 'q', 'log'];
    const cs = await Promise.all([open2(MY), open2(RS)]);
    let found = null, loose = false, refused = false;
    for (const c of cs) await c.query("SET NAMES utf8mb4 COLLATE utf8mb4_bin");
    const setup = history.length;
    for (let i = 0; i < setup + COUNT && !found && !refused; i++) {
      const s = i < setup ? { sql: history[i] } : statement();
      if (i >= setup) history.push(s.sql);
      if (i < setup && !s.sql.startsWith('INSERT')) {
        const [m, r] = await Promise.all(cs.map((c) => run(c, s.sql)));
        if (m.errno !== undefined && r.errno === undefined) {
          const e = minors[`CREATE refused with ${m.errno}`] ??= { n: 0, round, sql: s.sql, m, r, ddl: [] };
          e.n++;
          refused = true;
          break;
        }
        if (m.errno !== r.errno) found = [`ERROR ${m.errno ?? 'none'} / ${r.errno ?? 'none'}`, m, r];
        // Without one of its tables a round would only compare error 1146.
        else if (m.errno !== undefined) refused = true;
      } else {
        const x = await step(cs, s.sql, tables);
        found = x.found;
        if (x.minor && !s.loose) {
          const e = minors[x.minor[0]] ??= { n: 0 };
          if (!e.n++ || s.sql.length < e.sql.length) Object.assign(e, { round, sql: s.sql, m: x.minor[1], r: x.minor[2], ddl: history.filter((h) => h.startsWith('CREATE')) });
        }
        stats.statements++;
        if (x.m.errno !== undefined) stats.errors++;
      }
      loose = !!s.loose || AUTO || onlyIdsDiffer(found, history) || onlyCountsMore(found, history.at(-1));
      if (found) history.length = i + 1;
    }
    for (const c of cs) c.destroy();
    if (!found) continue;
    if (loose) stats.loose++; else stats.differences++;
    if (loose && !SHOW_LOOSE) continue;
    const { list, found: f } = await reduce(history, found);
    console.log(`--- ${loose ? 'loose ' : ''}seed ${SEED} round ${round}: ${f[0]}\n${list.join(';\n')};\n  mysql   ${shown(f[1])}\n  rustsql ${shown(f[2])}`);
  }
  for (const cfg of [MY, RS]) { const c = await open2(cfg); await c.query(`DROP DATABASE ${DB}`); await c.end(); }
  for (const [k, e] of Object.entries(minors)) console.log(`minor ${k}: ${e.n}, as in round ${e.round}: ${e.sql}\n  mysql   ${shown(e.m)}\n  rustsql ${shown(e.r)}${args.includes('--ddl') ? '\n' + e.ddl.join('\n') : ''}`);
  console.log(JSON.stringify({ ...stats, minor: Object.fromEntries(Object.entries(minors).map(([k, e]) => [k, e.n])) }));
}
main().catch((e) => { console.error(e); process.exit(2); });
