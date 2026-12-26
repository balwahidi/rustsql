// node memory.cjs <rustsql binary> [filter regex]   what the server process takes under small limits (Linux).
// It fills a database once under run/, then runs every case on a fresh server with a copy of it, and
// prints the most memory that the process held (VmHWM) and what it held at the end (VmRSS).
const mysql = require('mysql2/promise');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const bin = path.resolve(process.argv[2]);
const only = new RegExp(process.argv[3] || '.');
const MB = 1 << 20;
const LIMITS = ['--max-query-memory-bytes', 32 * MB, '--max-total-query-memory-bytes', 64 * MB, '--max-undo-bytes', 32 * MB, '--max-transaction-bytes', 64 * MB].map(String);
const dir = path.join(__dirname, 'run', `memory-${process.pid}`);
const N = +(process.env.ROWS || 200000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const status = (pid) => {
  try {
    const text = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const kb = (name) => +(new RegExp(`${name}:\\s*(\\d+)`).exec(text) || [0, 0])[1] / 1024;
    return { peak: kb('VmHWM'), rss: kb('VmRSS') };
  } catch { return null; }
};

const serve = (data, flags) => new Promise((resolve, reject) => {
  const child = spawn(bin, ['serve', '--port', '0', '--user', 'app', '--database', 'app_db', '--data-dir', data, ...flags],
    { env: { ...process.env, RUSTSQL_PASSWORD: 'auditpass' }, stdio: ['ignore', 'pipe', fs.openSync(`${data}.log`, 'w')] });
  const server = { child, dead: null, seen: { peak: 0, rss: 0 } };
  server.exited = new Promise((done) => child.on('exit', (code, signal) => { server.dead = signal || `exit ${code}`; done(); }));
  server.watch = setInterval(() => { const s = status(child.pid); if (s && s.peak) server.seen = s; }, 50);
  let out = '';
  child.stdout.on('data', (d) => {
    out += d;
    const line = /\{"ready":true[^\n]*\}/.exec(out);
    if (line) { server.port = JSON.parse(line[0]).port; resolve(server); }
  });
  server.exited.then(() => reject(new Error(`server did not start: ${fs.readFileSync(`${data}.log`, 'utf8')}`)));
});
const stop = async (server) => {
  clearInterval(server.watch);
  if (!server.dead) server.child.kill('SIGTERM');
  const late = setTimeout(() => server.child.kill('SIGKILL'), 20000);
  await server.exited;
  clearTimeout(late);
};

const connect = async (server) => {
  const c = await mysql.createConnection({ host: '127.0.0.1', port: server.port, user: 'app', password: 'auditpass', database: 'app_db', rowsAsArray: true });
  c.on('error', () => {});
  return c;
};
const many = async (server, n) => { const all = []; for (let i = 0; i < n; i++) all.push(await connect(server)); return all; };

// What a statement ended with: "rows n", "changed n", or the number of its error.
const short = (e) => e.errno || e.code || e.message.slice(0, 40);
const run = async (c, sql, values) => {
  try {
    const [r] = await (values ? c.execute(sql, values) : c.query(sql));
    return Array.isArray(r) ? `rows ${r.length}` : `changed ${r.affectedRows}`;
  } catch (e) { return `${short(e)}`; }
};
const tally = (all) => {
  const n = new Map();
  for (const a of all) n.set(a, (n.get(a) || 0) + 1);
  return [...n].map(([a, k]) => (k > 1 ? `${k}x ${a}` : a)).join(', ');
};
const chunks = async (c, sql, step) => {
  const out = [];
  for (let a = 1; a <= N; a += step) out.push(await run(c, sql(a, a + step - 1)));
  return out;
};

// A statement of a prepared statement with a long value that is sent in pieces.
const longData = async (c, bytes) => {
  const statement = await c.prepare('SELECT LENGTH(?)');
  const id = statement.statement.id, piece = Buffer.alloc(4 * MB, 'x');
  for (let sent = 0; sent < bytes; sent += piece.length) {
    const head = Buffer.alloc(11);
    head.writeUIntLE(7 + piece.length, 0, 3);
    head[3] = 0; head[4] = 0x18; head.writeUInt32LE(id, 5); head.writeUInt16LE(0, 9);
    c.connection.stream.write(head);
    if (!c.connection.stream.write(piece)) await new Promise((r) => c.connection.stream.once('drain', r));
  }
  return statement;
};

const CASES = {
  sort: async (s) => run(await connect(s), 'SELECT id, s FROM t ORDER BY s, id'),
  hashjoin: async (s) => run(await connect(s), 'SELECT COUNT(*) FROM t a JOIN t b ON a.k = b.k'),
  groupby: async (s) => run(await connect(s), 'SELECT s, COUNT(*) FROM t GROUP BY s HAVING COUNT(*) > 1'),
  window: async (s) => run(await connect(s), 'SELECT MAX(r) FROM (SELECT ROW_NUMBER() OVER (PARTITION BY g ORDER BY s) r FROM t) q'),
  derived: async (s) => run(await connect(s), 'SELECT COUNT(*) FROM (SELECT DISTINCT id, k, g, s FROM t) q'),
  slowclient: async (s) => {
    const c = await connect(s);
    const done = run(c, 'SELECT id, s FROM t');
    c.connection.stream.pause();
    await sleep(3000);
    c.connection.stream.resume();
    return done;
  },
  update: async (s) => {
    const c = await connect(s);
    return tally([await run(c, 'BEGIN'), await run(c, `UPDATE t SET k = k + 1 WHERE id <= ${N / 4}`), await run(c, 'COMMIT')].slice(1));
  },
  insertsel: async (s) => {
    const c = await connect(s);
    return tally([await run(c, 'BEGIN'), await run(c, `INSERT INTO t2 SELECT * FROM t WHERE id <= ${N / 4}`), await run(c, 'COMMIT')].slice(1));
  },
  autoinsert: async (s) => run(await connect(s), 'INSERT INTO t2 SELECT * FROM t'),
  txlimit: async (s) => {
    const c = await connect(s);
    await run(c, 'BEGIN');
    const first = await run(c, 'UPDATE t SET k = k + 1');
    return tally([first, await run(c, 'COMMIT')]);
  },
  snapshot: async (s) => {
    const [a, b] = await many(s, 2);
    await run(a, 'BEGIN');
    await run(a, 'SELECT COUNT(*) FROM t');
    const writes = [];
    for (let round = 0; round < 4; round++) writes.push(...await chunks(b, (x, y) => `UPDATE t SET k = k + 1 WHERE id BETWEEN ${x} AND ${y}`, 20000));
    return `writer ${tally(writes)}; reader ${await run(a, 'SELECT COUNT(*), SUM(k) FROM t')}`;
  },
  // Eight long reads, each from another moment, while every row changes again and again.
  longreads: async (s) => {
    const readers = await many(s, 8);
    const writer = await connect(s);
    const reads = [], writes = [];
    for (const r of readers) {
      reads.push(run(r, `SELECT COUNT(*) FROM t WHERE IF(id % 1000 = 0, SLEEP(0.1), 0) = 0`));
      await sleep(100);
      writes.push(...await chunks(writer, (x, y) => `UPDATE t SET k = k + 1 WHERE id BETWEEN ${x} AND ${y}`, 20000));
    }
    return `writer ${tally(writes)}; readers ${tally(await Promise.all(reads))}`;
  },
  literals: async (s) => {
    const c = await connect(s);
    const values = '(1),'.repeat(2 * MB) + '(1)';
    return run(c, `INSERT INTO n (v) VALUES ${values}`);
  },
  inlist: async (s) => run(await connect(s), `SELECT COUNT(*) FROM t WHERE id IN (${'1,'.repeat(4 * MB)}1)`),
  packets: async (s) => {
    const all = await many(s, 32);
    const text = 'x'.repeat(24 * MB);
    return tally(await Promise.all(all.map((c) => run(c, `SELECT LENGTH('${text}')`))));
  },
  longdata: async (s) => {
    const all = await many(s, 8);
    const statements = [];
    for (const c of all) statements.push(await longData(c, 56 * MB));
    return tally(await Promise.all(statements.map(async (st) => {
      try { const [r] = await st.execute(['']); return `rows ${r.length}`; } catch (e) { return `${short(e)}`; }
    })));
  },
  prepared: async (s) => {
    const c = await connect(s);
    const out = [];
    for (let i = 0; i < 200; i++) {
      try { await c.prepare(`SELECT ${i} IN (${'1,'.repeat(20000)}?)`); out.push('ok'); } catch (e) { out.push(`${short(e)}`); }
    }
    return tally(out);
  },
  conns200: async (s) => {
    const all = await many(s, 200);
    return tally(await Promise.all(all.map((c) => run(c, 'SELECT id, s FROM t WHERE id <= 20000 ORDER BY s'))));
  },
  tx32update: async (s) => {
    const all = await many(s, 32);
    const step = N / 32;
    await Promise.all(all.map((c) => run(c, 'BEGIN')));
    const changed = await Promise.all(all.map((c, i) => run(c, `UPDATE t SET k = k + 1 WHERE id BETWEEN ${i * step + 1} AND ${(i + 1) * step}`)));
    const ends = await Promise.all(all.map((c) => run(c, 'COMMIT')));
    return `${tally(changed)}; commit ${tally(ends)}`;
  },
  tx32insert: async (s) => {
    const all = await many(s, 32);
    return tally(await Promise.all(all.map((c, i) => run(c, `INSERT INTO t2 SELECT id + ${i * N}, k, g, s FROM t WHERE id <= 30000`))));
  },
  // Each transaction changes few rows, all over the table, so that its pages are all of them.
  tx32pages: async (s) => {
    const all = await many(s, 32);
    await Promise.all(all.map((c) => run(c, 'BEGIN')));
    const changed = await Promise.all(all.map((c, i) => run(c, `UPDATE t SET k = k + 1 WHERE id IN (${Array.from({ length: 2000 }, (_, j) => j * 100 + i + 1).join(',')})`)));
    return `${tally(changed)}; commit ${tally(await Promise.all(all.map((c) => run(c, 'COMMIT'))))}`;
  },
  temp16: async (s) => {
    const all = await many(s, 16);
    const out = [];
    for (const c of all) out.push(await run(c, 'CREATE TEMPORARY TABLE x AS SELECT * FROM t WHERE id <= 50000'));
    return tally(out);
  },
  // Each connection once needs much, one after the other, and all stay: what does the server keep?
  keep32: async (s) => {
    const all = await many(s, 32);
    const out = [];
    for (const c of all) out.push(await run(c, 'SELECT id, s FROM t WHERE id <= 50000 ORDER BY s'));
    await sleep(500);
    return tally(out);
  },
};

const fill = async () => {
  const data = path.join(dir, 'template');
  fs.mkdirSync(data, { recursive: true });
  const server = await serve(data, []);
  const c = await connect(server);
  await c.query('CREATE TABLE t (id INT PRIMARY KEY, k INT NOT NULL, g INT NOT NULL, s VARCHAR(200) NOT NULL)');
  await c.query('CREATE TABLE t2 LIKE t');
  await c.query('CREATE TABLE n (id INT AUTO_INCREMENT PRIMARY KEY, v INT)');
  for (let done = 0; done < N; done += 5000) {
    const rows = Array.from({ length: 5000 }, (_, i) => { const id = done + i + 1; return `(${id},${(id * 7919) % N},${id % 50},'${String((id * 104729) % N).padStart(8, '0')}${'abcdefghij'.repeat(19)}')`; });
    await c.query(`INSERT INTO t VALUES ${rows.join(',')}`);
  }
  await c.end();
  await stop(server);
  return data;
};

(async () => {
  if (process.platform !== 'linux') throw new Error('needs /proc');
  const template = await fill();
  console.log(`limits: query 32 MB, all queries 64 MB, undo 32 MB, transaction 64 MB; ${N} rows of 200 bytes`);
  console.log('case        peak MB  end MB  seconds  answers  result');
  for (const [name, work] of Object.entries(CASES)) {
    if (!only.test(name)) continue;
    const data = path.join(dir, name);
    fs.cpSync(template, data, { recursive: true });
    const server = await serve(data, LIMITS);
    const started = Date.now();
    let result, timer;
    try {
      result = await Promise.race([work(server), server.exited.then(() => `server died: ${server.dead}`),
        new Promise((_, no) => { timer = setTimeout(() => no(new Error('no answer in 180 s')), 180000); })]);
    } catch (e) { result = `${short(e)}`; }
    clearTimeout(timer);
    const seconds = (Date.now() - started) / 1000;
    const end = status(server.child.pid);
    if (end && end.peak) server.seen = end;
    let answers = 'no';
    if (!server.dead) {
      try {
        const c = await connect(server);
        const [r] = await c.query('SELECT 1');
        if (r[0][0] === 1) answers = 'yes';
        await c.end();
      } catch (e) { answers = `${short(e)}`; }
    }
    console.log(name.padEnd(11), server.seen.peak.toFixed(0).padStart(7), server.seen.rss.toFixed(0).padStart(7), seconds.toFixed(1).padStart(8), answers.padStart(8), '', result);
    await stop(server);
    fs.rmSync(data, { recursive: true, force: true });
  }
  fs.rmSync(dir, { recursive: true, force: true });
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(2); });
