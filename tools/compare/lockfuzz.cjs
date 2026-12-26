// Interleavings of 2 to 4 sessions, run on MySQL and on RustSQL: after every step which sessions wait and
// what has finished with which rows, count or error number, and at the end the data.
//
//   node lockfuzz.cjs --port 34120 --cases lockcases.txt [--only text] [--show]
//   node lockfuzz.cjs --port 34120 --seed 1 --rounds 200 [--sessions 3] [--steps 14] [--iso rr,rc,ser]
//                     [--kinds sec,fk,insert,read] [--stop 5] [--brief] [--no-shrink] [--plans]
//   node lockfuzz.cjs --port 34120 --seed 1 --rounds 20 --timeouts      every wait runs into 1205
//   node lockfuzz.cjs --mysql-only --seed 1 --rounds 300                 MySQL against itself
//   node lockfuzz.cjs --locks "CREATE TABLE t (...); INSERT ..." "SELECT ... FOR UPDATE" [--iso rc]
//
// Nothing is decided by a sleep. A step is over when performance_schema.data_lock_waits lists as many
// waiting transactions of the case's database as statements have not answered, the same ones twice in a
// row; a cycle of waits is given time to be resolved. A session that waits gets no new statement. At the
// end the sessions commit in the order A, B, C, D. HANG is reported when nothing can move, or a
// statement neither answers nor is listed.
//
// Rows that are deleted but not purged are ends of gaps in MySQL. So after a commit that may have left
// some, the script waits until the purge has passed them; while a session of the case holds a snapshot it
// waits only as far as that snapshot lets the purge go. Cases run on MySQL one after another, so that the
// snapshot of one does not hold back another. A case that differs is run again on MySQL, twice, or 30
// times if two sessions have waited at once; if MySQL differs from itself it counts as unstable.
//
// Case files: `# title`, `setup: SQL` (before the first title: the default), `also: SQL` (the default
// and more), `iso: rr rc ser`, `timeout: 1` (every wait runs into 1205), `begin: A B`, and `A: SQL`.
const mysql = require('mysql2/promise');
const fs = require('fs');
const args = process.argv.slice(2);
const has = (n) => args.includes(n);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const SEED = +opt('--seed', 1), ROUNDS = +opt('--rounds', 0), FIRST = +opt('--first', 0), STEPS = +opt('--steps', 14);
const SESSIONS = Math.min(4, Math.max(2, +opt('--sessions', 3))), STOP = +opt('--stop', 5), JOBS = +opt('--jobs', 4);
const ISOS = { rr: 'REPEATABLE READ', rc: 'READ COMMITTED', ser: 'SERIALIZABLE' };
const MY_ONLY = has('--mysql-only'), OTHER = MY_ONLY ? 'mysql#2' : 'rustsql';
const MY = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' };
const RS = { host: '127.0.0.1', port: +opt('--port', 34120), user: 'app', password: 'auditpass' };
const PREFIX = `lf_${process.pid}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const text = (v) => v === null ? null : Buffer.isBuffer(v) ? v.toString('hex') : typeof v === 'object' ? JSON.stringify(v) : String(v);
const sorted = (rows) => rows.map((r) => JSON.stringify(r)).sort().map((r) => JSON.parse(r));
const connect = async (cfg) => {
  const c = await mysql.createConnection({ ...cfg, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
  c.on('error', () => {});
  return c;
};
const CHANGES = /^\s*(UPDATE|DELETE|REPLACE)\b|\bON\s+DUPLICATE\b/i; // may leave rows to purge
// one at a time
let queue = Promise.resolve();
const alone = (f) => { const p = queue.then(f); queue = p.catch(() => {}); return p; };

// ---------------- one server ----------------
class Side {
  constructor(cfg, db) { this.cfg = cfg; this.db = db; this.mine = cfg === MY; this.s = {}; this.stuck = 0; }

  async open() {
    this.mon = await connect(this.cfg);
    if (this.mine) await alone(async () => {
      await this.mon.query(`CREATE DATABASE IF NOT EXISTS ${PREFIX}_probe`);
      await this.mon.query(`CREATE TABLE IF NOT EXISTS ${PREFIX}_probe.p (v INT)`);
      await this.mon.query(`INSERT INTO ${PREFIX}_probe.p SELECT 0 FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM ${PREFIX}_probe.p)`);
    });
    return this;
  }

  // ends the sessions that still wait, and the transactions of the others
  async release() {
    for (const x of Object.values(this.s).sort((a, b) => !!b.pending - !!a.pending)) {
      if (x.pending) { x.dead = true; await this.mon.query(`KILL ${x.id}`).catch(() => {}); x.c.destroy(); }
      else if (!x.dead) await x.c.query('ROLLBACK');
    }
  }

  async reset(sc) {
    await this.release();
    await this.mon.query(`DROP DATABASE IF EXISTS ${this.db}`);
    await this.mon.query(`CREATE DATABASE ${this.db} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci`);
    await this.mon.query(`USE ${this.db}`);
    for (const sql of sc.setup) {
      // statistics that change by themselves would change plans
      const s = this.mine && /^\s*CREATE TABLE/i.test(sql) ? `${sql} STATS_AUTO_RECALC=0` : sql;
      await this.mon.query(s).catch((e) => { throw new Error(`setup: ${e.message}\n${s}`); });
    }
    this.tables = (await this.mon.query({ sql: `SELECT TABLE_NAME FROM information_schema.tables WHERE table_schema = '${this.db}' AND TABLE_TYPE = 'BASE TABLE' ORDER BY 1`, rowsAsArray: true }))[0].map((r) => r[0]);
    for (const t of this.tables) await this.mon.query(`ANALYZE TABLE ${t}`);
    for (const [i, name] of sc.names.entries()) {
      let x = this.s[name];
      if (!x || x.dead) {
        x = this.s[name] = { name, c: await connect(this.cfg) };
        x.id = x.c.threadId; // for KILL
      }
      x.iso = sc.iso[i % sc.iso.length];
      Object.assign(x, { inTx: false, view: 0, wrote: false, pending: null });
      await x.c.query(`USE ${this.db}`);
      await x.c.query(`SET SESSION TRANSACTION ISOLATION LEVEL ${ISOS[x.iso]}`);
      await x.c.query(`SET SESSION innodb_lock_wait_timeout = ${sc.timeout || 20}`);
    }
    this.names = sc.names;
    this.timeout = sc.timeout;
    this.done = {};
    this.unpurged = this.check = false;
    // new tables hold nothing to purge unless the setup itself takes rows away
    if (this.mine && sc.setup.some((q) => CHANGES.test(q))) await this.waitPurge(await this.probe());
  }

  busy() { return this.names.map((n) => this.s[n]).filter((x) => x.pending); }

  send(x, sql) {
    x.pending = sql;
    x.promise = x.c.query({ sql, rowsAsArray: true })
      .then(([r]) => Array.isArray(r) ? { rows: /\bORDER\s+BY\b/i.test(sql) ? r.map((v) => v.map(text)) : sorted(r.map((v) => v.map(text))) } : { affected: r.affectedRows },
        (e) => ({ errno: e.errno ?? e.code, msg: e.message, lost: !!e.fatal }))
      .then((res) => {
        if (x.dead) return; // killed by release()
        x.pending = null;
        x.dead = res.lost;
        this.done[x.name] = [sql, res];
        this.account(x, sql, res);
      });
  }

  // which transaction is open, and whether there may be something to purge
  account(x, sql, res) {
    const close = () => {
      if (x.wrote) this.unpurged = true;
      if (x.wrote || x.view) this.check = true;
      x.inTx = x.wrote = false;
      x.view = 0;
    };
    if (/^\s*(BEGIN|START\s+TRANSACTION)/i.test(sql)) { close(); x.inTx = true; }
    else if (/^\s*(COMMIT|ROLLBACK(?!(\s+WORK)?\s+TO))\b/i.test(sql) || res.errno === 1213) close();
    else {
      if (CHANGES.test(sql) && res.affected) x.wrote = true;
      if (!x.inTx) close();
    }
  }

  // The transactions that wait for a lock in this database, and whether some of them wait in a circle.
  // Which session a transaction belongs to is not asked: MySQL names the thread that made the lock
  // object, which is another one once a record has moved, and RustSQL names none.
  async waits() {
    const [rows] = await this.mon.query({
      rowsAsArray: true,
      sql: `SELECT w.REQUESTING_ENGINE_TRANSACTION_ID, w.BLOCKING_ENGINE_TRANSACTION_ID FROM performance_schema.data_lock_waits w ${this.mine
        ? `JOIN performance_schema.data_locks l ON l.ENGINE = w.ENGINE AND l.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID WHERE l.OBJECT_SCHEMA = '${this.db}'`
        : `WHERE w.OBJECT_SCHEMA = '${this.db}'`}`,
    });
    const edges = new Map();
    for (const [from, to] of rows) edges.set(String(from), [...(edges.get(String(from)) || []), String(to)]);
    const seen = new Map();
    const cyclic = (n) => {
      if (seen.has(n)) return seen.get(n);
      seen.set(n, true);
      const r = (edges.get(n) || []).some(cyclic);
      seen.set(n, r);
      return r;
    };
    return { n: edges.size, cycle: [...edges.keys()].some(cyclic), sig: JSON.stringify([...edges].map(([a, b]) => [a, b.sort()]).sort()) };
  }

  // waits until every statement has answered or waits; true if that does not come
  async settle() {
    const start = Date.now();
    let last = null, since = 0;
    for (let pause = 3; this.busy().length; pause = Math.min(pause * 2, 20)) {
      await Promise.race([...this.busy().map((x) => x.promise), sleep(pause)]);
      let busy = this.busy();
      if (!busy.length) break;
      const w = await this.waits();
      busy = this.busy();
      // only a statement that has not answered can wait, so as many waiters as those means all of them
      if (busy.length && w.n === busy.length) {
        const sig = busy.map((x) => x.name) + w.sig;
        if (sig !== last) { last = sig; since = Date.now(); pause = 3; }
        // MySQL looks for deadlocks in a thread of its own
        else if (!w.cycle || Date.now() - since > 2500) return false;
      } else last = null;
      if (Date.now() - start > 8000) return true;
    }
    return false;
  }

  async status() {
    const s = (await this.mon.query('SHOW ENGINE INNODB STATUS'))[0][0].Status;
    return { next: +/Trx id counter (\d+)/.exec(s)[1], done: +/Purge done for trx's n:o < (\d+)/.exec(s)[1], idle: /state: running but idle/.test(s) };
  }
  // commits something for the purge to pass; returns a number above everything committed before
  async probe() {
    const { next } = await this.status();
    await this.mon.query(`UPDATE ${PREFIX}_probe.p SET v = v + 1`);
    return next;
  }
  async waitPurge(target) {
    const start = Date.now();
    for (let first = 0; ; await sleep(2)) {
      const s = await this.status();
      if (s.done > target) {
        first ||= Date.now();
        if (s.idle || Date.now() - first > 20) return;
      }
      if (Date.now() - start > 1000) { this.stuck++; return; } // somebody else's snapshot
    }
  }

  async step(name, sql) {
    const x = this.s[name];
    // a plain read under REPEATABLE READ opens a snapshot that lasts until the transaction ends
    if (this.mine && x.inTx && !x.view && x.iso === 'rr' && /^\s*(SELECT|WITH|\()/i.test(sql) && (!/FOR\s+(UPDATE|SHARE)|LOCK\s+IN\s+SHARE/i.test(sql) || /\(\s*SELECT/i.test(sql)))
      x.view = await this.probe();
    this.send(x, sql);
    let hang = await this.settle();
    if (this.mine && !hang && this.check && this.unpurged) {
      const views = this.names.map((n) => this.s[n].view).filter(Boolean);
      await this.waitPurge(views.length ? Math.min(...views) : await this.probe());
      this.unpurged = views.length > 0;
      hang = await this.settle(); // purging a row wakes those who wait for it
    }
    this.check = false;
    const waits = this.busy().map((y) => y.name);
    if (this.timeout && !hang) await Promise.all(this.busy().map((y) => y.promise));
    else hang ||= waits.length === this.names.length;
    const done = this.done;
    this.done = {};
    return { done, waits: waits.sort(), hang };
  }

  async dump() {
    const out = {};
    for (const t of this.tables) out[t] = sorted((await this.mon.query({ sql: `SELECT * FROM ${t}`, rowsAsArray: true }))[0].map((r) => r.map(text)));
    return out;
  }

  // Runs a case. `next` gives the steps one by one, knowing which sessions are free.
  async play(sc, next) {
    await this.reset(sc);
    const trace = [];
    let hang = false;
    const run = async (s, sql) => {
      const r = await this.step(s, sql);
      trace.push({ s, sql, ...r });
      hang = r.hang;
    };
    for (let i = 0; !hang; i++) {
      const step = next ? next(i, this.names.filter((n) => !this.s[n].pending)) : sc.steps[i];
      if (!step) break;
      if (this.s[step[0]].pending) trace.push({ s: step[0], sql: step[1], skipped: true });
      else await run(...step);
    }
    while (!hang) {
      const free = this.names.find((n) => !this.s[n].pending && this.s[n].inTx);
      if (!free) break;
      await run(free, 'COMMIT');
    }
    hang ||= this.busy().length > 0;
    return { trace, hang, data: hang ? null : await this.dump() };
  }

  async close() {
    await this.release();
    await this.mon.query(`DROP DATABASE IF EXISTS ${this.db}`);
    for (const x of Object.values(this.s)) x.c.destroy();
    this.mon.destroy();
  }
}

// ---------------- comparing ----------------
const short = (s, n = 300) => s.length > n ? s.slice(0, n) + '...' : s;
const result = (r) => !r ? 'nothing' : r.errno !== undefined ? `error ${r.errno}` : r.rows ? short(JSON.stringify(r.rows)) : `ok ${r.affected}`;
function outcome(t) {
  if (t.skipped) return 'skipped, the session waits';
  const own = t.done[t.s]?.[1];
  const out = [t.waits.includes(t.s) ? `waits${own ? `, then ${result(own)}` : ''}` : result(own)];
  for (const [s, [, r]] of Object.entries(t.done).sort()) if (s !== t.s) out.push(`${s} finishes: ${result(r)}`);
  const still = t.waits.filter((s) => s !== t.s);
  if (still.length) out.push(`${still} still waiting`);
  return out.join('; ') + (t.hang ? '; HANG' : '');
}
function compare(a, b, other = OTHER) {
  for (let i = 0; i < Math.max(a.trace.length, b.trace.length); i++) {
    const m = a.trace[i], r = b.trace[i];
    if (!m || !r || m.s !== r.s || m.sql !== r.sql) return { at: i, kind: 'sessions end differently' };
    if (m.skipped && r.skipped) continue;
    if (m.skipped || r.skipped) return { at: i, kind: 'sessions end differently' };
    const all = [...new Set([...Object.keys(m.done), ...Object.keys(r.done)])].sort();
    for (const s of all) {
      const p = m.done[s]?.[1], q = r.done[s]?.[1];
      if (p?.errno === q?.errno) continue;
      if (p && q) return { at: i, kind: `error: mysql ${p.errno ?? 'none'}, ${other} ${q.errno ?? 'none'}` };
      if ((p || q).errno !== undefined) return { at: i, kind: `error ${(p || q).errno} only on ${p ? 'mysql' : other}` };
    }
    const only = (x, y) => x.waits.some((s) => !y.waits.includes(s));
    if (only(m, r) || only(r, m)) return { at: i, kind: only(m, r) && only(r, m) ? 'different sessions wait' : only(m, r) ? `mysql waits, ${other} does not` : `${other} waits, mysql does not` };
    for (const s of all) {
      const p = m.done[s]?.[1], q = r.done[s]?.[1];
      if (p.errno === undefined && JSON.stringify(p) !== JSON.stringify(q)) return { at: i, kind: p.rows ? 'rows' : 'affected rows' };
    }
    if (m.hang !== r.hang) return { at: i, kind: `HANG on ${m.hang ? 'mysql' : other}` };
  }
  return JSON.stringify(a.data) === JSON.stringify(b.data) ? null : { at: a.trace.length, kind: 'data' };
}
function transcript(sc, a, b, d, other = OTHER) {
  const out = [...sc.setup.map((s) => s + ';'), `-- ${sc.names.map((n, i) => `${n} ${sc.iso[i % sc.iso.length]}`).join(', ')}`];
  for (const [i, t] of a.trace.entries()) {
    if (d && i > d.at) break;
    out.push(`${t.s}: ${t.sql}  -> ${outcome(t)}`);
    if (d && i === d.at && b.trace[i]) out.push(`     ${other}: ${b.trace[i].s === t.s && b.trace[i].sql === t.sql ? '' : `${b.trace[i].s}: ${b.trace[i].sql}  -> `}${outcome(b.trace[i])}`);
  }
  if (d?.kind === 'data') out.push(`mysql   ${short(JSON.stringify(a.data), 900)}`, `${other} ${short(JSON.stringify(b.data), 900)}`);
  return out.join('\n');
}

// Both servers, then MySQL again if they differ. `my` and `other` are the two sides of a worker.
async function judge(sc, my, other, next) {
  const a = await alone(() => my.play(sc, next));
  if (next) sc.steps = a.trace.map((t) => [t.s, t.sql]).slice(0, sc.length());
  const b = MY_ONLY ? await alone(() => other.play(sc)) : await other.play(sc);
  const d = compare(a, b);
  // Two sessions that are woken together run in whatever order their threads get, so where two have
  // waited at once it takes many runs to see that MySQL does not always do the same.
  const queued = d && a.trace.slice(0, d.at + 1).some((t) => !t.skipped && t.waits.length > 1);
  for (let i = 0; d && i < (queued ? 30 : 2); i++) {
    const again = await alone(() => my.play(sc));
    const u = compare(a, again, 'mysql again');
    if (u) return { a, b: again, d: u, unstable: true };
  }
  return { a, b, d };
}
async function worker(i) {
  const my = await new Side(MY, `${PREFIX}_${i}`).open();
  const other = await new Side(MY_ONLY ? MY : RS, `${PREFIX}_${i}${MY_ONLY ? 'm' : ''}`).open();
  return [my, other];
}

// ---------------- scripted cases ----------------
function parse(file) {
  const base = [], cases = [];
  let c = null;
  for (const [n, line] of fs.readFileSync(file, 'utf8').split('\n').entries()) {
    const m = /^(#|setup:|also:|iso:|timeout:|begin:|[A-D]:)\s*(.*?)\s*$/.exec(line);
    if (!line.trim() || line.startsWith('--')) continue;
    if (!m) throw new Error(`${file}:${n + 1}: ${line}`);
    const [, k, v] = m;
    if (k === '#') cases.push(c = { title: v, iso: ['rr'], setup: [], steps: [], timeout: 0, own: false });
    else if (k === 'setup:' && !c) base.push(v);
    else if (k === 'setup:') { c.own = true; c.setup.push(v); }
    else if (k === 'also:') c.setup.push(v);
    else if (k === 'iso:') c.iso = v.split(/[ ,]+/);
    else if (k === 'timeout:') c.timeout = +v;
    else if (k === 'begin:') c.steps.push(...v.split(/[ ,]+/).map((s) => [s, 'BEGIN']));
    else c.steps.push([k[0], v]);
  }
  return cases.flatMap((x) => x.iso.map((iso) => ({ ...x, title: `${x.title} [${iso}]`, iso: [iso], setup: x.own ? x.setup : [...base, ...x.setup], names: [...new Set(x.steps.map((s) => s[0]))].sort() })));
}

async function runCases() {
  const cases = parse(opt('--cases')).filter((c) => c.title.includes(opt('--only', '')));
  const [my, other] = await worker(0);
  const stats = { cases: cases.length, differ: 0, unstable: 0, hang: 0, kinds: {} };
  for (const sc of cases) {
    const { a, b, d, unstable } = await judge(sc, my, other);
    if (a.hang) stats.hang++;
    if (has('--show')) console.log(`=== ${sc.title}\n${transcript(sc, a, a, null)}\n${JSON.stringify(a.data)}`);
    if (!d) continue;
    if (unstable) stats.unstable++;
    else { stats.differ++; stats.kinds[d.kind] = (stats.kinds[d.kind] || 0) + 1; }
    console.log(`--- ${unstable ? 'UNSTABLE ' : ''}${sc.title}: ${d.kind}`);
    if (!has('--brief')) console.log(transcript(sc, a, b, d, unstable ? 'mysql again' : OTHER));
  }
  if (my.stuck) stats.purgeStuck = my.stuck;
  console.log(JSON.stringify(stats));
  await my.close();
  await other.close();
  return stats.differ + stats.unstable;
}

// ---------------- random cases ----------------
const GROUPS = {
  schema: ['sec', 'comp', 'nopk', 'str', 'fk'],
  statement: { read: 18, share: 9, nowait: 5, plain: 7, insert: 20, ignore: 3, upsert: 5, replace: 4, update: 9, move: 7, delete: 10, insel: 3, sub: 3, multi: 2, sp: 5 },
};
const KINDS = opt('--kinds', '').split(',').filter(Boolean);
const chosen = (all) => { const l = all.filter((k) => KINDS.includes(k)); return l.length ? l : all; };
const unknown = KINDS.filter((k) => !GROUPS.schema.includes(k) && !(k in GROUPS.statement));
if (unknown.length) throw new Error(`--kinds ${unknown}: one of ${[...GROUPS.schema, ...Object.keys(GROUPS.statement)]}`);

function random(seed, round) {
  let S = (Math.imul(seed, 1000003) + round * 7919) >>> 0;
  const rnd = () => { S = (S + 0x6D2B79F5) >>> 0; let t = S; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const ri = (n) => Math.floor(rnd() * n), pick = (l) => l[ri(l.length)], chance = (p) => rnd() < p;
  const some = (l, n) => { const c = l.slice(); return Array.from({ length: Math.min(n, c.length) }, () => c.splice(ri(c.length), 1)[0]); };
  const range = (from, to, step) => Array.from({ length: Math.floor((to - from) / step) + 1 }, (_, i) => from + i * step);
  const letters = 'abcdefghijklmnopqrstu'.split('');

  // Values: `has` are those of the rows, `any` also those of the gaps between them and beyond the ends.
  const num = (from, to, step) => ({ has: range(from, to, step), any: range(from - step, to + step, step / 2) });
  const id = num(10, 120, 10), few = num(10, 50, 10), uq = num(10, 160, 10), x = { has: [0, 1, 2], any: [0, 1, 2] };
  const key = { has: letters.filter((_, i) => i % 2).map((c) => `'${c}'`), any: [...letters, 'B', 'D'].map((c) => `'${c}'`) };
  // a part of the values that most statements of the round meet in
  const hot = rnd();
  const val = (d) => chance(0.5) ? d.any[Math.min(d.any.length - 1, Math.floor(hot * d.any.length) + ri(4))] : chance(0.6) ? pick(d.has) : pick(d.any);
  const table = (name, cols, pk, indexes) => ({ name, cols, pk, indexes: [...(pk.length ? [['PRIMARY', pk]] : []), ...indexes] });

  const kind = pick(chosen(GROUPS.schema));
  const tables = [], setup = [], rows = [];
  const fill = (t, n, keys, value) => {
    for (const k of some(keys, n)) rows.push(`INSERT INTO ${t.name} VALUES (${value(k).join(', ')})`);
  };
  if (kind === 'sec') {
    const t = table('t', { id, v: few, u: uq, x }, ['id'], [['kv', ['v']], ['ku', ['u']]]), s = table('s', { id, v: few }, ['id'], []);
    setup.push('CREATE TABLE t (id INT PRIMARY KEY, v INT, u INT, x INT, KEY kv (v), UNIQUE KEY ku (u))', 'CREATE TABLE s (id INT PRIMARY KEY, v INT)');
    const u = some(uq.has, 12);
    fill(t, 5 + ri(6), id.has, (k) => [k, pick(few.has), chance(0.1) ? 'NULL' : u.pop(), pick(x.has)]);
    fill(s, 2 + ri(3), id.has, (k) => [k, pick(few.has)]);
    tables.push(t, s);
  } else if (kind === 'comp') {
    const a = num(10, 40, 10), b = num(10, 50, 10);
    const t = table('t', { a, b, v: few, x }, ['a', 'b'], [['kv', ['v']]]);
    setup.push('CREATE TABLE t (a INT, b INT, v INT, x INT, PRIMARY KEY (a, b), KEY kv (v))');
    fill(t, 5 + ri(8), a.has.flatMap((p) => b.has.map((q) => [p, q])), ([p, q]) => [p, q, pick(few.has), pick(x.has)]);
    tables.push(t);
  } else if (kind === 'nopk') {
    const t = table('t', { v: id, u: uq, x }, [], [['kv', ['v']], ['ku', ['u']]]);
    setup.push('CREATE TABLE t (v INT, u INT, x INT, KEY kv (v), UNIQUE KEY ku (u))');
    const u = some(uq.has, 12);
    fill(t, 5 + ri(6), id.has, (k) => [chance(0.2) ? pick(id.has) : k, chance(0.1) ? 'NULL' : u.pop(), pick(x.has)]);
    tables.push(t);
  } else if (kind === 'str') {
    const t = table('t', { k: key, v: few, x }, ['k'], [['kv', ['v']]]);
    setup.push('CREATE TABLE t (k VARCHAR(10) PRIMARY KEY, v INT, x INT, KEY kv (v))');
    fill(t, 5 + ri(5), key.has, (k) => [k, pick(few.has), pick(x.has)]);
    tables.push(t);
  } else {
    const pid = num(10, 90, 10);
    const p = table('p', { id: pid, v: few, x }, ['id'], [['kv', ['v']]]), c = table('c', { id, pid, x }, ['id'], [['kp', ['pid']]]);
    const action = () => pick(['', 'CASCADE', 'CASCADE', 'SET NULL']);
    const del = action(), upd = action();
    setup.push('CREATE TABLE p (id INT PRIMARY KEY, v INT, x INT, KEY kv (v))',
      `CREATE TABLE c (id INT PRIMARY KEY, pid INT, x INT, KEY kp (pid), FOREIGN KEY (pid) REFERENCES p (id)${del && ` ON DELETE ${del}`}${upd && ` ON UPDATE ${upd}`})`);
    fill(p, 4 + ri(4), pid.has, (k) => [k, pick(few.has), pick(x.has)]);
    const parents = rows.map((r) => +/\((\d+)/.exec(r)[1]);
    fill(c, 3 + ri(4), id.has, (k) => [k, chance(0.1) ? 'NULL' : pick(parents), pick(x.has)]);
    tables.push(p, c);
  }

  const condition = (t, cols) => {
    const [c0, c1] = cols, v = () => val(t.cols[c0]), op = () => pick(['>', '>=', '<', '<=']);
    const pair = () => [v(), v()].sort((p, q) => p > q ? 1 : -1);
    let c = c1 && chance(0.5) ? `${c0} = ${v()} AND ${c1} ${pick(['=', '=', '>', '>=', '<', '<='])} ${val(t.cols[c1])}` : pick([
      () => `${c0} = ${v()}`, () => `${c0} = ${v()}`, () => `${c0} = ${v()}`, () => `${c0} IN (${v()}, ${v()}, ${v()})`,
      () => `${c0} ${op()} ${v()}`, () => `${c0} ${op()} ${v()}`,
      () => { const [p, q] = pair(); return `${c0} BETWEEN ${p} AND ${q}`; },
      () => { const [p, q] = pair(); return `${c0} ${pick(['>', '>='])} ${p} AND ${c0} ${pick(['<', '<='])} ${q}`; },
    ])();
    if (chance(0.1) && t.cols.x) c += ` AND x = ${pick(x.has)}`;
    return c;
  };
  // where a statement reads: an index that it is made to use, or the whole table
  const access = (t) => {
    if (t.cols.x && (chance(0.1) || !t.indexes.length)) return { where: chance(0.3) ? '' : ` WHERE x ${pick(['=', '=', '<>', '>'])} ${pick(x.has)}`, force: '', hint: '', cols: [] };
    const [name, cols] = pick(t.indexes);
    return { where: ` WHERE ${condition(t, cols)}`, force: ` FORCE INDEX (${name})`, hint: `/*+ INDEX(${t.name} ${name}) */ `, cols };
  };
  const order = (t, a, limit) => {
    if (!a.cols.length || !t.pk.length || !chance(limit)) return '';
    const dir = pick(['', '', ' DESC']);
    return ` ORDER BY ${[...new Set([...a.cols, ...t.pk])].map((c) => c + dir).join(', ')}${chance(0.6) ? ` LIMIT ${1 + ri(3)}` : ''}`;
  };
  const row = (t) => `(${Object.values(t.cols).map((d) => chance(0.03) ? 'NULL' : val(d)).join(', ')})`;
  const weights = chosen(Object.keys(GROUPS.statement)).filter((k) => kind === 'sec' || !['insel', 'sub', 'multi'].includes(k));
  const total = weights.reduce((n, k) => n + GROUPS.statement[k], 0);
  const statement = () => {
    if (!weights.length) return 'SELECT 1';
    let n = rnd() * total;
    const k = weights.find((w) => (n -= GROUPS.statement[w]) < 0) || weights[0];
    const t = kind === 'sec' ? tables[chance(0.9) ? 0 : 1] : pick(tables);
    const a = access(t);
    const cols = () => a.cols.length && t.pk.length && chance(0.2) ? [...new Set([...a.cols, ...t.pk])].join(', ') : '*';
    const read = (lock) => `SELECT ${cols()} FROM ${t.name}${a.force}${a.where}${order(t, a, 0.3)} ${lock}`;
    const main = tables[0], m = access(main);
    switch (k) {
      case 'read': return read('FOR UPDATE');
      case 'share': return read('FOR SHARE');
      case 'nowait': return read(`FOR ${pick(['UPDATE', 'SHARE'])} ${pick(['NOWAIT', 'SKIP LOCKED'])}`);
      case 'plain': return chance(0.5) ? `SELECT * FROM ${t.name}${a.force}${a.where}` : `SELECT * FROM ${t.name}`;
      case 'insert': return `INSERT INTO ${t.name} VALUES ${row(t)}${chance(0.15) ? `, ${row(t)}` : ''}`;
      case 'ignore': return `INSERT IGNORE INTO ${t.name} VALUES ${row(t)}, ${row(t)}`;
      case 'upsert': return `INSERT INTO ${t.name} VALUES ${row(t)} ON DUPLICATE KEY UPDATE ${t.cols.x ? 'x = x + 1' : `v = ${val(few)}`}`;
      case 'replace': return `REPLACE INTO ${t.name} VALUES ${row(t)}`;
      case 'update': return `UPDATE ${a.hint}${t.name} SET ${t.cols.x ? 'x = x + 1' : `v = v + 1`}${a.where}${order(t, a, 0.25)}`;
      case 'move': {
        const c = pick([...new Set(t.indexes.flatMap(([, l]) => l))]);
        return `UPDATE ${a.hint}${t.name} SET ${c} = ${val(t.cols[c])}${a.where}${order(t, a, 0.25)}`;
      }
      case 'delete': return `DELETE ${a.hint}FROM ${t.name}${a.where}${order(t, a, 0.25)}`;
      case 'insel': return `INSERT INTO t (id, v, x) SELECT id + ${pick([0, 1, 5, 100])}, v, 0 FROM s FORCE INDEX (PRIMARY) WHERE id ${pick(['=', '>', '<', '>='])} ${val(id)}`;
      case 'sub': {
        const sub = `FROM s FORCE INDEX (PRIMARY) WHERE id ${pick(['=', '>', '<'])} ${val(id)}`;
        return chance(0.5) ? `UPDATE ${m.hint}t SET x = (SELECT COUNT(*) ${sub})${m.where}`
          : `SELECT * FROM t${m.force}${m.where}${m.where ? ' AND' : ' WHERE'} EXISTS (SELECT 1 ${sub}) FOR ${pick(['UPDATE', 'SHARE'])}`;
      }
      case 'multi': return `${chance(0.6) ? 'UPDATE t JOIN s ON s.id = t.id SET t.x = s.v' : 'DELETE t FROM t JOIN s ON s.id = t.id'} WHERE s.id ${pick(['=', '>', '<'])} ${val(id)}`;
      default: return pick(['SAVEPOINT s', 'SAVEPOINT s', 'ROLLBACK TO s', 'ROLLBACK TO s', 'RELEASE SAVEPOINT s']);
    }
  };

  const names = ['A', 'B', 'C', 'D'].slice(0, SESSIONS);
  const levels = opt('--iso', 'rr,rr,rr,rc,rc,ser').split(',');
  const level = pick(levels);
  const iso = names.map(() => chance(0.85) ? level : pick(levels));
  const pools = names.map(() => {
    const pool = ['BEGIN'];
    while (pool.length < STEPS) {
      for (let i = 2 + ri(4); i > 0; i--) pool.push(statement());
      pool.push(chance(0.7) ? 'COMMIT' : 'ROLLBACK');
      if (chance(0.2)) pool.push(statement());
      pool.push('BEGIN');
    }
    return pool;
  });
  const order_ = Array.from({ length: STEPS }, () => rnd());
  return { kind, title: `seed ${seed} round ${round} (${kind}, ${iso})`, ddl: setup, rows, setup: [...setup, ...rows], names, iso, pools, order: order_, timeout: has('--timeouts') ? 1 : 0 };
}

// What EXPLAIN says about the way to the rows, in the words that decide what is locked. RustSQL does not
// list the subqueries of a statement, so their table is left out; it is read by the index that they name.
async function plan(side, sql) {
  let rows;
  try { [rows] = await side.mon.query('EXPLAIN ' + sql); } catch (e) { return `error ${e.errno}`; }
  const out = rows.filter((r) => !/^(INSERT|REPLACE)$/.test(r.select_type) && !(sql.includes('(SELECT') && r.table === 's')).map((r) => {
    if (!r.type) return '*'; // MySQL has looked the row up already and not found it
    let { type, key } = r;
    if (['const', 'eq_ref', 'ref', 'range'].includes(type)) type = 'key';
    else if (type === 'ALL' || (type === 'index' && key === 'PRIMARY')) { type = 'full'; key = null; }
    return `${r.table} ${type} ${key ?? ''}`;
  });
  return out.sort().join(', ') || '*';
}
const plans = new Map(); // shape of a statement -> whether both servers read the same way
async function samePlans(sc, my, other) {
  const shape = (sql) => `${sc.kind} ${sql.replace(/'\w'|\b\d+\b|\bNULL\b/g, '?')}`;
  const need = [...new Set(sc.pools.flat())].filter((q) => /^(SELECT|UPDATE|DELETE|INSERT INTO t \()/.test(q));
  const fresh = [...new Map(need.filter((q) => !plans.has(shape(q))).map((q) => [shape(q), q])).values()];
  if (fresh.length) {
    await alone(async () => {
      await other.reset(sc);
      const theirs = [];
      for (const q of fresh) theirs.push(await plan(other, q));
      await my.reset(sc);
      for (const [i, q] of fresh.entries()) {
        const mine = await plan(my, q), same = mine === theirs[i] || mine.includes('*') || theirs[i].includes('*');
        // without the row MySQL says nothing about the way; ask again when a row is there
        if (mine.includes('*') && same) continue;
        plans.set(shape(q), same);
        if (!same && has('--plans')) console.log(`plan differs: ${q}\n  mysql ${mine}\n  ${OTHER} ${theirs[i]}`);
      }
    });
  }
  sc.pools = sc.pools.map((p) => p.filter((q) => plans.get(shape(q)) !== false));
}

// Drops steps and rows while the same kind of difference remains.
async function shrink(sc, found, my, other) {
  let items = [...sc.rows, ...sc.steps], best = found;
  const make = (l) => {
    const rows = l.filter((i) => typeof i === 'string');
    return { ...sc, rows, setup: [...sc.ddl, ...rows], steps: l.filter((i) => typeof i !== 'string') };
  };
  const until = Date.now() + 30000;
  for (let size = Math.ceil(items.length / 4); size >= 1; size = size === 1 ? 0 : Math.ceil(size / 2)) {
    for (let i = items.length - size; i > -size && Date.now() < until; i -= size) {
      const from = Math.max(0, i), l = items.slice(0, from).concat(items.slice(i + size));
      const c = make(l), x = await judge(c, my, other).catch(() => ({})); // a child row without its parent
      if (x.d && !x.unstable && x.d.kind === found.d.kind) { items = l; best = { ...x, sc: c }; i = Math.min(i, items.length); }
    }
  }
  return best;
}

async function runRandom() {
  const stats = { seed: SEED, rounds: 0, steps: 0, waits: 0, differ: 0, unstable: 0, hang: 0, kinds: {} };
  const sides = [];
  let next = FIRST;
  await Promise.all(Array.from({ length: Math.min(JOBS, ROUNDS) }, async (_, w) => {
    const [my, other] = await worker(w);
    sides.push(my, other);
    while (next < FIRST + ROUNDS && stats.differ < STOP) {
      const round = next++, sc = random(SEED, round);
      await samePlans(sc, my, other);
      const left = sc.pools.map((p) => p.slice()), taken = [];
      sc.length = () => taken.length;
      const x = await judge(sc, my, other, (i, free) => {
        const open = free.filter((n) => left[sc.names.indexOf(n)].length);
        if (i >= STEPS || !open.length) return null;
        const s = open[Math.floor(sc.order[i] * open.length)];
        taken.push([s, left[sc.names.indexOf(s)].shift()]);
        return taken.at(-1);
      });
      stats.rounds++;
      stats.steps += x.a.trace.length;
      stats.waits += x.a.trace.filter((t) => !t.skipped && t.waits.includes(t.s)).length;
      if (x.a.hang) stats.hang++;
      if (!x.d) continue;
      if (x.unstable) {
        stats.unstable++;
        console.log(`--- UNSTABLE ${sc.title}: ${x.d.kind}${has('--brief') ? '' : '\n' + transcript(sc, x.a, x.b, x.d, 'mysql again')}`);
        continue;
      }
      stats.differ++;
      stats.kinds[x.d.kind] = (stats.kinds[x.d.kind] || 0) + 1;
      const s = has('--no-shrink') || has('--brief') ? x : await shrink(sc, x, my, other);
      console.log(`--- ${sc.title}: ${s.d.kind}${has('--brief') ? '' : '\n' + transcript(s.sc || sc, s.a, s.b, s.d)}`);
    }
  }));
  const stuck = sides.reduce((n, s) => n + s.stuck, 0);
  if (stuck) stats.purgeStuck = stuck;
  stats.skippedShapes = [...plans.values()].filter((v) => !v).length;
  console.log(JSON.stringify(stats));
  for (const s of sides) await s.close();
  return stats.differ + stats.unstable;
}

// ---------------- looking up MySQL's locks ----------------
async function locks() {
  const i = args.indexOf('--locks');
  const split = (s) => s.split(/;\s*(?=(?:[^']*'[^']*')*[^']*$)/).map((q) => q.trim()).filter(Boolean);
  const side = await new Side(MY, `${PREFIX}_locks`).open();
  await side.reset({ setup: split(args[i + 1]), names: ['A'], iso: [opt('--iso', 'rr')] });
  const c = side.s.A.c;
  await c.query('BEGIN');
  for (const q of split(args[i + 2])) {
    try {
      const [r] = await c.query({ sql: q, rowsAsArray: true });
      console.log(`${q}  -> ${Array.isArray(r) ? JSON.stringify(r) : 'ok ' + r.affectedRows}`);
    } catch (e) { console.log(`${q}  -> error ${e.errno} ${e.message}`); }
  }
  const [rows] = await side.mon.query(`SELECT OBJECT_NAME, INDEX_NAME, LOCK_TYPE, LOCK_MODE, LOCK_STATUS, LOCK_DATA FROM performance_schema.data_locks WHERE OBJECT_SCHEMA = '${side.db}' ORDER BY OBJECT_NAME, INDEX_NAME, LOCK_DATA`);
  for (const r of rows) console.log('  ' + Object.values(r).map((v) => v ?? '-').join('  '));
  await c.query('ROLLBACK');
  await side.close();
  return 0;
}

async function main() {
  const failed = await (has('--locks') ? locks() : has('--cases') ? runCases() : ROUNDS ? runRandom() : Promise.reject(new Error('--cases, --rounds or --locks; see the top of this file')));
  const c = await connect(MY);
  await c.query(`DROP DATABASE IF EXISTS ${PREFIX}_probe`);
  c.destroy();
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(2); });
