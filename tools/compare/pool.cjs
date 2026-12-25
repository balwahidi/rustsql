// Pools, transactions, reset, concurrency, multipleStatements, streaming, named placeholders.
const { mysql, REF, RS, setupDb, dropDb, ser } = require('./pool_lib.cjs');
const raw = require('mysql2');
const DB = 'drivers_pool';
const only = process.argv[2];

async function run(k, cfg) {
  const out = [];
  const log = (label, v) => out.push([label, v]);
  const pool = mysql.createPool({ ...cfg, database: DB, connectionLimit: 80, namedPlaceholders: true, multipleStatements: true, waitForConnections: true });
  const step = async (label, fn) => {
    const t = Date.now();
    try { log(label, await fn()); } catch (e) { log(label, `ERR ${e.errno ?? e.code} ${e.message.slice(0, 140)}`); }
    if (process.env.TIMING) console.log(k, label, Date.now() - t, 'ms');
  };
  await pool.query('CREATE TABLE acct (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(30), bal INT NOT NULL, hits INT NOT NULL DEFAULT 0)');
  await pool.query('INSERT INTO acct (name, bal) VALUES ?', [Array.from({ length: 100 }, (_, i) => ['u' + i, 1000])]);

  await step('named placeholders execute', async () => { const [r] = await pool.execute('SELECT id, name FROM acct WHERE id = :id OR name = :name OR id = :id ORDER BY id', { id: 3, name: 'u5' }); return JSON.stringify(r); });
  await step('named placeholders query', async () => { const [r] = await pool.query('SELECT id FROM acct WHERE id = :id', { id: 3 }); return JSON.stringify(r); });
  await step('multi statements', async () => { const [r] = await pool.query('SELECT 1 AS a; SELECT 2 AS b; UPDATE acct SET hits = hits WHERE id = 1; SELECT 3 AS c'); return JSON.stringify(r.map(x => Array.isArray(x) ? x : { affected: x.affectedRows, changed: x.changedRows })); });
  await step('multi statements error midway', async () => { const c = await pool.getConnection(); try { try { await c.query('UPDATE acct SET hits = 1 WHERE id = 1; SELECT * FROM nope; UPDATE acct SET hits = 2 WHERE id = 1'); } catch (e) { const [r] = await c.query('SELECT hits FROM acct WHERE id = 1'); return `errno ${e.errno}, hits=${r[0].hits}`; } return 'no error'; } finally { c.release(); } });
  await step('multi statements transaction', async () => { const [r] = await pool.query('BEGIN; UPDATE acct SET bal = bal - 1 WHERE id = 2; COMMIT; SELECT bal FROM acct WHERE id = 2'); return JSON.stringify(r[3]); });
  await step('commit/rollback', async () => { const c = await pool.getConnection(); try { await c.beginTransaction(); await c.query('UPDATE acct SET bal = 0 WHERE id = 3'); await c.rollback(); const [a] = await c.query('SELECT bal FROM acct WHERE id = 3'); await c.beginTransaction(); await c.query('UPDATE acct SET bal = 5 WHERE id = 3'); await c.commit(); const [b] = await c.query('SELECT bal FROM acct WHERE id = 3'); return a[0].bal + ',' + b[0].bal; } finally { c.release(); } });
  await step('isolation between pooled conns', async () => { const a = await pool.getConnection(), b = await pool.getConnection(); try { await a.beginTransaction(); await a.query('UPDATE acct SET bal = 111 WHERE id = 4'); const [x] = await b.query('SELECT bal FROM acct WHERE id = 4'); await a.commit(); const [y] = await b.query('SELECT bal FROM acct WHERE id = 4'); return x[0].bal + ',' + y[0].bal; } finally { a.release(); b.release(); } });
  await step('SET TRANSACTION ISOLATION READ COMMITTED', async () => { const c = await pool.getConnection(); try { await c.query('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED'); const [r] = await c.query('SELECT @@transaction_isolation v'); await c.query('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ'); return r[0].v; } finally { c.release(); } });
  await step('autocommit=0 then rollback', async () => { const c = await pool.getConnection(); try { await c.query('SET autocommit=0'); await c.query('UPDATE acct SET bal = 7 WHERE id = 6'); await c.query('ROLLBACK'); await c.query('SET autocommit=1'); const [r] = await c.query('SELECT bal FROM acct WHERE id = 6'); return r[0].bal; } finally { c.release(); } });
  await step('reset() clears session state', async () => {
    const c = await pool.getConnection();
    try {
      await c.query('SET @x = 5'); await c.query('SET autocommit = 0'); await c.query('UPDATE acct SET bal = 9 WHERE id = 7');
      await c.query('CREATE TEMPORARY TABLE tmp1 (a INT)').catch(e => log('temporary table', `ERR ${e.errno} ${e.message.slice(0, 80)}`));
      await c.execute('SELECT ? + 1', [1]);
      await c.reset();
      const [a] = await c.query('SELECT @x AS x, @@autocommit AS ac');
      const [b] = await c.query('SELECT bal FROM acct WHERE id = 7');
      let t; try { await c.query('SELECT * FROM tmp1'); t = 'tmp exists'; } catch (e) { t = 'tmp errno ' + e.errno; }
      return JSON.stringify([a[0], b[0].bal, t]);
    } finally { c.release(); }
  });
  await step('execute after reset (stale stmt cache)', async () => { const c = await pool.getConnection(); try { await c.execute('SELECT id FROM acct WHERE id = ?', [1]); await c.reset(); try { const [r] = await c.execute('SELECT id FROM acct WHERE id = ?', [2]); return JSON.stringify(r); } catch (e) { return 'ERR ' + e.errno + ' ' + e.message; } } finally { c.release(); } });
  await step('changeUser', async () => { const c = await pool.getConnection(); try { await c.changeUser({ user: cfg.user, password: cfg.password }); const [r] = await c.query('SELECT 1 AS a'); return r[0].a; } finally { c.release(); } });
  await step('ping', async () => { const c = await pool.getConnection(); try { await c.ping(); return 'ok'; } finally { c.release(); } });
  await step('USE db', async () => { const c = await pool.getConnection(); try { await c.query('USE ' + DB); const [r] = await c.query('SELECT DATABASE() d'); return r[0].d; } finally { c.release(); } });
  await step('lastInsertId', async () => { const [r] = await pool.execute('INSERT INTO acct (name, bal) VALUES (?, ?)', ['ins', 1]); const c = await pool.getConnection(); try { const [r2] = await c.query('INSERT INTO acct (name, bal) VALUES (?, ?), (?, ?)', ['a', 1, 'b', 2]); const [s] = await c.query('SELECT LAST_INSERT_ID() AS l, @@identity AS i').catch(async () => c.query('SELECT LAST_INSERT_ID() AS l')); return `${r.insertId},${r2.insertId},${s[0].l}`; } finally { c.release(); } });
  await step('warnings / SHOW WARNINGS', async () => { const c = await pool.getConnection(); try { const [r] = await c.query('INSERT IGNORE INTO acct (id, name, bal) VALUES (1, "dup", 1)'); const [w] = await c.query('SHOW WARNINGS'); const [n] = await c.query('SHOW COUNT(*) WARNINGS').catch(e => [[{ err: e.errno }]]); return JSON.stringify([r.warningStatus, w, n]); } finally { c.release(); } });

  // 80 pooled clients doing transfers
  await step('80 concurrent transfer workers', async () => {
    const errors = {};
    const t0 = Date.now();
    const rnd = (s) => () => (s = (s * 48271) % 2147483647);
    let ok = 0;
    await Promise.all(Array.from({ length: 80 }, async (_, w) => {
      const r = rnd(w + 1);
      for (let i = 0; i < 8; i++) {
        let c;
        try {
          c = await pool.getConnection();
          const from = 11 + r() % 40, to = 51 + r() % 40;
          await c.beginTransaction();
          const [a] = await c.execute('SELECT bal FROM acct WHERE id = ? FOR UPDATE', [String(from)]);
          await c.execute('UPDATE acct SET bal = bal - 1, hits = hits + 1 WHERE id = ?', [String(from)]);
          await c.execute('UPDATE acct SET bal = bal + 1 WHERE id = ?', [String(to)]);
          await c.commit();
          ok++;
        } catch (e) { errors[`${e.errno ?? e.code} ${e.message.slice(0, 90)}`] = (errors[`${e.errno ?? e.code} ${e.message.slice(0, 90)}`] || 0) + 1; try { await c.rollback(); } catch {} }
        finally { c?.release(); }
      }
    }));
    const [s] = await pool.query('SELECT SUM(bal) s, SUM(hits) h FROM acct WHERE id BETWEEN 11 AND 90');
    if (process.env.TIMING) console.log(k, 'transfer ms', Date.now() - t0);
    return `ok=${ok} sum=${s[0].s} hits=${s[0].h} errors=${JSON.stringify(errors)}`;
  });
  // text-protocol transfer workers with JS numbers
  await step('100 concurrent autocommit workers (pool of 80)', async () => {
    const errors = {}; let ok = 0; const t0 = Date.now();
    await Promise.all(Array.from({ length: 100 }, async (_, w) => {
      for (let i = 0; i < 10; i++) {
        try {
          await pool.query('INSERT INTO acct (name, bal) VALUES (?, ?)', [`w${w}`, i]);
          const [r] = await pool.query('SELECT COUNT(*) c FROM acct WHERE name = ?', [`w${w}`]);
          await pool.query('UPDATE acct SET bal = bal + 1 WHERE name = ?', [`w${w}`]);
          if (r[0].c >= 1) ok++;
        } catch (e) { errors[`${e.errno ?? e.code} ${e.message.slice(0, 90)}`] = (errors[`${e.errno ?? e.code} ${e.message.slice(0, 90)}`] || 0) + 1; }
      }
    }));
    const [s] = await pool.query("SELECT COUNT(*) c, COUNT(DISTINCT name) n FROM acct WHERE name LIKE 'w%'");
    if (process.env.TIMING) console.log(k, 'autocommit ms', Date.now() - t0);
    return `ok=${ok} rows=${s[0].c} names=${s[0].n} errors=${JSON.stringify(errors)}`;
  });
  await step('server still alive', async () => { const [r] = await pool.query('SELECT 1 a'); return r[0].a; });
  await pool.end();

  // streaming large result set
  await step2();
  async function step2() {
    const c = await mysql.createConnection({ ...cfg, database: DB });
    await c.query('CREATE TABLE big (id INT PRIMARY KEY, pad VARCHAR(200))');
    const t0 = Date.now();
    for (let base = 0; base < 40000; base += 20) {
      const rows = Array.from({ length: 20 }, (_, i) => [base + i, 'p'.repeat(150)]);
      await c.query('INSERT INTO big VALUES ?', [rows]);
    }
    if (process.env.TIMING) console.log(k, 'load 40k ms', Date.now() - t0);
    c.destroy();
    await step('stream 40k rows', () => new Promise((resolve) => {
      const rc = raw.createConnection({ ...cfg, database: DB });
      let n = 0, sum = 0; const t = Date.now(); let paused = 0;
      const s = rc.query('SELECT id, pad FROM big ORDER BY id').stream({ highWaterMark: 100 });
      s.on('data', (row) => { n++; sum += row.id; if (n % 5000 === 0) { paused++; s.pause(); setTimeout(() => s.resume(), 30); } });
      s.on('error', (e) => { rc.destroy(); resolve(`ERR ${e.errno ?? e.code} ${e.message.slice(0, 100)} after ${n}`); });
      s.on('end', () => { if (process.env.TIMING) console.log(k, 'stream ms', Date.now() - t); rc.destroy(); resolve(`n=${n} sum=${sum}`); });
    }));
    await step('execute large result 40k', async () => { const cc = await mysql.createConnection({ ...cfg, database: DB }); try { const [r] = await cc.execute('SELECT id, pad FROM big ORDER BY id'); return `n=${r.length}`; } finally { cc.destroy(); } });
    await step('large result self-join 40k x 1', async () => { const cc = await mysql.createConnection({ ...cfg, database: DB }); try { const [r] = await cc.query('SELECT a.id, a.pad, b.pad AS p2, a.pad AS p3 FROM big a JOIN big b ON a.id = b.id'); return `n=${r.length}`; } finally { cc.destroy(); } });
    await step('slow reader (pause 3s mid-stream)', () => new Promise((resolve) => {
      const rc = raw.createConnection({ ...cfg, database: DB });
      let n = 0;
      const s = rc.query('SELECT id, pad FROM big ORDER BY id').stream({ highWaterMark: 10 });
      s.on('data', () => { n++; if (n === 100) { s.pause(); setTimeout(() => s.resume(), 3000); } });
      s.on('error', (e) => { rc.destroy(); resolve(`ERR ${e.errno ?? e.code} ${e.message.slice(0, 100)} after ${n}`); });
      s.on('end', () => { rc.destroy(); resolve(`n=${n}`); });
    }));
  }
  return out;
}
(async () => {
  await setupDb(DB);
  const a = await run('mysql', REF);
  const b = await run('rustsql', RS);
  const mb = new Map(b.map(([l, v]) => [l, v]));
  let d = 0;
  for (const [l, v] of a) {
    const same = mb.get(l) === v;
    if (!same) d++;
    console.log(`${same ? 'same' : 'DIFF'} ${l}\n     mysql:   ${v}${same ? '' : '\n     rustsql: ' + mb.get(l)}`);
  }
  console.log(a.length, 'steps', d, 'differences');
  await dropDb(DB);
  process.exit(0);
})();
