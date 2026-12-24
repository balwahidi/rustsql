// Join-shape differential: INNER/LEFT/RIGHT/CROSS/comma/NATURAL/USING/LATERAL, null-rejecting and
// null-keeping WHERE, ORDER BY/LIMIT/GROUP BY/DISTINCT/HAVING; MySQL vs RustSQL after vs before,
// with and without indexes, with small buffers.
// node joinfuzz.cjs --port 34240 [--before-port 34241] --seed 1 --rounds 10 --queries 300
// Without --before-port it compares with MySQL only.
const { sqlLit, exec, compare, connect, MY, RS } = require('./fuzz.cjs');
const fs = require('fs');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const SEED = +opt('--seed', 1), ROUNDS = +opt('--rounds', 10), NQ = +opt('--queries', 300);
const OLD = args.includes('--before-port');
const BEFORE = { ...RS, port: +opt('--before-port', 34241) };
let S = SEED >>> 0;
const rnd = () => { S = (S + 0x6D2B79F5) >>> 0; let t = S; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const chance = (p) => rnd() < p;
const out = fs.createWriteStream(__dirname + `/join2_${SEED}.jsonl`);

const INT = () => pick([0, 1, 2, 3, 4, 7, -1]);
const STR = () => pick(['a', 'A', 'b', 'ab', 'c', '1']);
const DEC = () => pick(['0.00', '1.00', '1.50', '2.00', '7.00']);
// name -> columns after id (name, type, generator)
const TABS = {
  t1: [['k', 'INT', INT], ['s', 'VARCHAR(8)', STR], ['n', 'INT', INT]],
  t2: [['k', 'INT', INT], ['d', 'DECIMAL(8,2)', DEC], ['n', 'INT', INT]],
  t3: [['s', 'VARCHAR(8)', STR], ['k', 'BIGINT', INT], ['m', 'INT', INT]],
  t4: [['k', 'INT', INT], ['v', 'INT', INT], ['s', 'VARCHAR(8)', STR]],
};
const NAMES = Object.keys(TABS);
const colsOf = (t) => t === '__lat' ? ['id', 'k'] : ['id', ...TABS[t].map(c => c[0])];
const has = (t, c) => colsOf(t).includes(c);

function genQuery() {
  const n = 2 + ri(chance(0.3) ? 4 : 2);
  const tabs = [], al = [];
  for (let i = 0; i < n; i++) { tabs.push(pick(NAMES)); al.push('x' + i); }
  const refs = al.map((a, i) => ({ a, t: tabs[i] }));
  const col = (i, c) => `${al[i]}.${c && has(tabs[i], c) ? c : pick(colsOf(tabs[i]))}`;
  const numCol = (i) => `${al[i]}.${pick(colsOf(tabs[i]).filter(c => c !== 's'))}`;
  let from = `${tabs[0]} ${al[0]}`;
  let chainStart = 0;
  const visible = () => chainStart;
  let lateral = false, natural = false;
  for (let k = 1; k < n; k++) {
    const prev = () => visible() + ri(k - visible());
    const style = pick(['inner', 'inner', 'left', 'left', 'left', 'right', 'right', 'cross', 'comma', 'using', 'natural', 'lateral']);
    const cond = () => {
      const p = prev();
      const base = pick([
        () => `${col(p, 'k')} = ${al[k]}.k`,
        () => `${col(p, 'k')} = ${al[k]}.k`,
        () => `${al[k]}.id = ${col(p, pick(['id', 'k']))}`,
        () => `${numCol(p)} < ${numCol(k)}`,
        () => `${numCol(p)} <> ${numCol(k)}`,
        () => `${col(p, 'k')} <=> ${al[k]}.k`,
        () => has(tabs[p], 's') && has(tabs[k], 's') ? `${al[p]}.s = ${al[k]}.s` : `${col(p, 'n')} = ${al[k]}.id`,
      ])();
      return base + (chance(0.25) ? ` AND ${numCol(chance(0.5) ? p : k)} ${pick(['<', '>', '=', '<>'])} ${ri(6)}` : '');
    };
    const tk = `${tabs[k]} ${al[k]}`;
    if (style === 'inner') from += ` JOIN ${tk} ON ${cond()}`;
    else if (style === 'left') from += ` LEFT JOIN ${tk} ON ${cond()}`;
    else if (style === 'right') from += ` RIGHT JOIN ${tk} ON ${cond()}`;
    else if (style === 'cross') from += ` CROSS JOIN ${tk}`;
    else if (style === 'comma') { from += `, ${tk}`; chainStart = k; }
    else if (style === 'using') { from += ` ${pick(['JOIN', 'LEFT JOIN', 'RIGHT JOIN'])} ${tk} USING (k)`; natural = true; }
    else if (style === 'natural') { from += ` NATURAL ${pick(['', 'LEFT ', 'RIGHT '])}JOIN ${tk}`; natural = true; }
    else {
      const p = prev(), lt = pick(NAMES), corr = `l.k = ${col(p, 'k')}`;
      const body = chance(0.5)
        ? `SELECT l.id AS id, l.k AS k FROM ${lt} l WHERE ${corr} ORDER BY l.id LIMIT ${1 + ri(3)}`
        : `SELECT MAX(l.id) AS id, COUNT(*) AS k FROM ${lt} l WHERE ${corr}`;
      from += ` ${pick(['LEFT JOIN', 'JOIN'])} LATERAL (${body}) ${al[k]} ON ${chance(0.7) ? 'TRUE' : `${al[k]}.id > ${ri(10)}`}`;
      tabs[k] = '__lat';
      lateral = true;
    }
  }
  const realCols = (i) => tabs[i] === '__lat' ? ['id', 'k'] : colsOf(tabs[i]);
  const anyCol = (i) => `${al[i]}.${pick(realCols(i))}`;
  const num = (i) => `${al[i]}.${pick(realCols(i).filter(c => c !== 's'))}`;
  const pred = () => {
    const i = ri(n), j = ri(n);
    return pick([
      () => `${num(i)} = ${ri(8)}`,
      () => `${al[i]}.id = ${1 + ri(8)}`,
      () => `${al[i]}.id = ${1 + ri(8)}`,
      () => `${num(i)} > ${ri(6) - 1}`,
      () => `${anyCol(i)} IS NULL`,
      () => `${anyCol(i)} IS NOT NULL`,
      () => `${num(i)} IN (${ri(8)}, ${ri(8)})`,
      () => `${num(i)} NOT IN (${ri(8)}, ${chance(0.3) ? 'NULL' : ri(8)})`,
      () => `${num(i)} BETWEEN ${ri(4)} AND ${2 + ri(8)}`,
      () => `${num(i)} NOT BETWEEN ${chance(0.3) ? num(j) : ri(4)} AND ${2 + ri(8)}`,
      () => `${anyCol(i)} LIKE '${pick(['a%', '1', '%b', '_'])}'`,
      () => `${num(i)} <=> ${pick(['NULL', ri(5)])}`,
      () => `NOT (${num(i)} <=> ${ri(5)})`,
      () => `COALESCE(${num(i)}, ${ri(5)}) = ${ri(5)}`,
      () => `IFNULL(${num(i)}, 9) > ${ri(10)}`,
      () => `(${num(i)} = ${ri(8)} OR ${num(j)} = ${ri(8)})`,
      () => `(${num(i)} = ${ri(8)} OR ${anyCol(j)} IS NULL)`,
      () => `NOT (${num(i)} = ${ri(8)})`,
      () => `NOT (${num(i)} = ${ri(4)} AND ${num(j)} = ${ri(4)})`,
      () => `${num(i)} + 1 > ${num(j)}`,
      () => `CASE WHEN ${num(i)} IS NULL THEN 1 ELSE 0 END = ${ri(2)}`,
      () => `CONCAT(${anyCol(i)}, 'x') = '${ri(5)}x'`,
      () => `${num(i)} = ${num(j)}`,
    ])();
  };
  const wh = [];
  const nf = pick([0, 1, 1, 2, 2, 3]);
  for (let q = 0; q < nf; q++) wh.push(pred());
  // keep cross products bounded
  if (n > 2) for (let i = 0; i < n; i++) if (tabs[i] !== '__lat' && chance(n > 3 ? 0.8 : 0.4)) wh.push(`(${al[i]}.id <= ${n > 3 ? 8 : 25} OR ${al[i]}.id IS NULL)`);
  const w = wh.length ? ' WHERE ' + wh.join(' AND ') : '';
  const ids = al.map((a, i) => `${a}.id AS k${i}`);
  const order = al.map((_, i) => 'k' + i).join(', ');
  const c1 = anyCol(ri(n)), c2 = num(ri(n)), g = anyCol(ri(n));
  const kind = ri(10);
  let sql, ordered = true;
  if (kind === 0) sql = `SELECT COUNT(*), ${al.map(a => `COUNT(${a}.id), SUM(${a}.id)`).join(', ')}, MIN(${c1}), MAX(${c1}), COUNT(DISTINCT ${g}) FROM ${from}${w}`;
  else if (kind === 1) sql = `SELECT ${ids.join(', ')}, ${c1} AS p FROM ${from}${w} ORDER BY ${order}, p LIMIT ${pick([0, 1, 3, 10, 1000])}${chance(0.3) ? ' OFFSET ' + ri(5) : ''}`;
  else if (kind === 2) sql = `SELECT ${ids.join(', ')}, ${c1} AS p, ${c2} AS q FROM ${from}${w} ORDER BY ${order}, p, q`;
  else if (kind === 3) { sql = `SELECT ${g} AS g, COUNT(*) AS n, SUM(${c2}) AS s, MIN(${c1}) AS mn, MAX(${c1}) AS mx FROM ${from}${w} GROUP BY ${g}${chance(0.4) ? ` HAVING COUNT(*) > ${ri(4)}` : ''}`; ordered = false; }
  else if (kind === 4) { sql = `SELECT DISTINCT ${c1} AS a, ${c2} AS b FROM ${from}${w}`; ordered = false; }
  else if (kind === 5) sql = `SELECT DISTINCT ${c1} AS a, ${c2} AS b FROM ${from}${w} ORDER BY b DESC, a${chance(0.5) ? ' LIMIT ' + (1 + ri(10)) : ''}`;
  else if (kind === 6) { sql = natural && chance(0.6) ? `SELECT * FROM ${from}${w}` : `SELECT ${al.map((a, i) => `${a}.id`).join(', ')}, ${c1} FROM ${from}${w}`; ordered = false; }
  else if (kind === 7) sql = `SELECT ${g} AS g, COUNT(*) + SUM(${c2}) AS s FROM ${from}${w} GROUP BY ${g} ORDER BY s DESC, g LIMIT ${1 + ri(6)}`;
  else if (kind === 8) sql = `SELECT EXISTS(SELECT 1 FROM ${from}${w}), (SELECT COUNT(*) FROM ${from}${w})`;
  else sql = `SELECT ${ids.join(', ')}, ${c2} + 1 AS q FROM ${from}${w} ORDER BY q DESC, ${order} LIMIT ${1 + ri(20)}`;
  return { sql, ordered };
}

(async () => {
  let total = 0, mism = 0, errs = 0, regress = 0, changed = 0;
  const names = { my: `joins_k${opt('--port')}_${SEED}`, ni: `kni${SEED}`, an: `kan${SEED}` };
  for (let round = 0; round < ROUNDS; round++) {
    S = (SEED * 7919 + round * 104729) >>> 0;
    const data = {};
    for (const t of NAMES) {
      const size = chance(0.15) ? ri(3) : 5 + ri(40);
      data[t] = Array.from({ length: size }, (_, i) => [i + 1].concat(TABS[t].map(c => chance(0.15) ? null : c[2]())));
    }
    const adminM = await connect(MY), adminR = await connect(RS), adminB = OLD ? await connect(BEFORE) : null;
    const conns = {};
    // The servers have different default collations, so the comparison has to name one.
    const coll = round % 2 ? 'utf8mb4_bin' : 'utf8mb4_0900_ai_ci';
    const targets = [['my', MY, adminM, names.my], ['ni', RS, adminR, names.ni], ['an', RS, adminR, names.an], ...(OLD ? [['bni', BEFORE, adminB, names.ni], ['ban', BEFORE, adminB, names.an]] : [])];
    for (const [key, cfg, admin, db] of targets) {
      await admin.query(`DROP DATABASE IF EXISTS ${db}`);
      await admin.query(`CREATE DATABASE ${db} COLLATE ${coll}`);
      const c = await connect(cfg, db);
      const setup = key === 'an' ? [] : null;
      for (const t of NAMES) {
        const idx = key.endsWith('an') || (key === 'my' && round % 2) ? ', KEY(k)' + (has(t, 's') ? ', KEY(s)' : '') : '';
        const ddl = `CREATE TABLE ${t} (id INT NOT NULL PRIMARY KEY, ${TABS[t].map(x => x[0] + ' ' + x[1]).join(', ')}${idx})`;
        await c.query(ddl);
        const rows = data[t].map(r => '(' + r.map(v => v === null ? 'NULL' : typeof v === 'number' ? v : sqlLit(v)).join(',') + ')');
        setup?.push(ddl.replace(/\)$/, `) COLLATE ${coll}`), ...(rows.length ? [`INSERT INTO ${t} VALUES ${rows.join(',')}`] : []));
        for (let i = 0; i < rows.length; i += 20) await c.query(`INSERT INTO ${t} VALUES ${rows.slice(i, i + 20).join(',')}`);
        if (key.endsWith('an')) await c.query(`ANALYZE TABLE ${t}`);
      }
      conns[key] = c;
      if (setup) out.write(JSON.stringify({ round, setup }) + '\n');
    }
    for (const [key, cfg] of [['sp', RS], ...(OLD ? [['bsp', BEFORE]] : [])]) {
      conns[key] = await connect(cfg, names.an);
      await conns[key].query('SET SESSION sort_buffer_size = 32768, tmp_table_size = 1024, max_heap_table_size = 1024');
    }
    for (let qi = 0; qi < NQ; qi++) {
      const q = genQuery();
      total++;
      const m = await exec(conns.my, q.sql);
      if (m.errno !== undefined) errs++;
      for (const v of ['ni', 'an', 'sp']) {
        const r = await exec(conns[v], q.sql);
        if (r.errno === -1) { conns[v].destroy(); conns[v] = await connect(RS, names[v === 'sp' ? 'an' : v]); }
        const b = OLD ? await exec(conns['b' + v], q.sql) : m;
        if (OLD && b.errno === -1) { conns['b' + v].destroy(); conns['b' + v] = await connect(BEFORE, names[v === 'sp' ? 'an' : v]); }
        let cls = compare(m, r, q.ordered);
        if (cls === 'CASE' && coll !== 'utf8mb4_bin') cls = null;
        const was = compare(m, b, q.ordered);
        const diff = OLD && compare(b, r, q.ordered);
        const errDiff = OLD && (b.errno !== undefined || r.errno !== undefined) && b.errno !== r.errno;
        if (cls) mism++;
        if (cls && !was) regress++;
        if (diff || errDiff) changed++;
        if ((cls && !was) || diff || errDiff) {
          out.write(JSON.stringify({ round, qi, variant: v, cls, was, diff, errDiff, sql: q.sql, m: m.rows ? m.rows.slice(0, 5) : m, mn: m.rows?.length, b: b.rows ? b.rows.slice(0, 5) : b, bn: b.rows?.length, r: r.rows ? r.rows.slice(0, 5) : r, rn: r.rows?.length }) + '\n');
          break;
        }
      }
    }
    for (const k of Object.keys(conns)) conns[k].destroy();
    await adminM.query(`DROP DATABASE IF EXISTS ${names.my}`);
    for (const k of ['ni', 'an']) { await adminR.query(`DROP DATABASE IF EXISTS ${names[k]}`); if (OLD) await adminB.query(`DROP DATABASE IF EXISTS ${names[k]}`); }
    adminM.destroy(); adminR.destroy(); adminB?.destroy();
  }
  out.end();
  console.log(JSON.stringify({ seed: SEED, total, mism, errs, regress, changed }));
})().catch(e => { console.error(e.message, e.sql?.slice(0, 300)); process.exit(2); });
