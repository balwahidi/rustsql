// Crash-load harness: kill the server (own child PID) under concurrent load, verify a client-side ledger.
// usage: node crash.cjs <port> <dataDir> <rounds> <seed> [minMs maxMs]
const path = require('path'), cp = require('child_process'), fs = require('fs');
const mysql = require('mysql2/promise');
const BIN = process.env.RUSTSQL_BIN || path.join(__dirname, '../../target/release/rustsql' + (process.platform === 'win32' ? '.exe' : ''));
const [port, dataDir, rounds, seed0, minMs = '700', maxMs = '4000'] = process.argv.slice(2);
let seed = Number(seed0) || 1;
const rnd = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
const LENS = [0, 10, 300, 1990, 2000, 2048, 8100, 8192, 8300, 20000, 60000];
const body = (tag, len) => { let s = ''; let i = 0; while (s.length < len) s += tag + ':' + (i++) + ';'; return s.slice(0, len); };
const NW = 6;
function startServer() {
  return new Promise((res, rej) => {
    const p = cp.spawn(BIN, ['serve', '--port', port, '--user', 'app', '--database', 'app_db', '--data-dir', dataDir], { env: { ...process.env, RUSTSQL_PASSWORD: 'auditpass' } });
    let out = '', err = '';
    p.stdout.on('data', d => { out += d; if (out.includes('"ready":true')) res(p); });
    p.stderr.on('data', d => { err += d; fs.appendFileSync(dataDir + '.err', d); });
    p.on('exit', c => rej(new Error('server exited ' + c + ' ' + err + out)));
  });
}
const conn = () => mysql.createConnection({ host: '127.0.0.1', port: Number(port), user: 'app', password: 'auditpass', database: 'app_db' });
const exited = p => new Promise(r => { if (p.exitCode !== null || p.signalCode) r(); else p.on('exit', r); });
// model: per worker {parents: Map(id->{k,tag,len,kids:Map(id->{len,tag})}), ddl: Set(names), idx: bool}
const model = Array.from({ length: NW }, () => ({ parents: new Map(), ddl: new Map(), idx: false }));
const clone = m => ({ parents: new Map([...m.parents].map(([k, v]) => [k, { ...v, kids: new Map(v.kids) }])), ddl: new Map(m.ddl), idx: m.idx });
const pending = new Array(NW).fill(null); // state if the in-flight commit made it
let acks = 0, seq = 0;
let maxAckParentId = 0;
async function worker(w, alive) {
  let c;
  try { c = await conn(); } catch { return; }
  c.on('error', () => {});
  try {
    while (alive.v) {
      const m = model[w];
      const roll = rnd(100);
      if (roll < 4) { // DDL: create table with index + row, or drop
        const next = clone(m);
        if (m.ddl.size && rnd(2)) {
          const name = [...m.ddl.keys()][rnd(m.ddl.size)];
          next.ddl.delete(name); pending[w] = next; await c.query(`DROP TABLE ${name}`);
        } else {
          const name = `d_${w}_${++seq}`;
          next.ddl.set(name, true); pending[w] = next; await c.query(`CREATE TABLE ${name} (id INT PRIMARY KEY, v VARCHAR(100), KEY(v))`);
        }
        model[w] = next; pending[w] = null; acks++; continue;
      }
      if (roll < 7) { // DDL: add/drop index on the shared parent table
        const next = clone(m); next.idx = !m.idx; pending[w] = next;
        await c.query(next.idx ? `CREATE INDEX ix_w${w} ON parent (k, tag)` : `DROP INDEX ix_w${w} ON parent`);
        model[w] = next; pending[w] = null; acks++; continue;
      }
      const next = clone(m);
      await c.query('BEGIN');
      const nops = 1 + rnd(4);
      for (let o = 0; o < nops; o++) {
        const kind = rnd(100);
        const ids = [...next.parents.keys()];
        if (kind < 45 || ids.length === 0) {
          const tag = `w${w}-${++seq}`, len = LENS[rnd(LENS.length)], k = rnd(1000);
          const [r] = await c.execute('INSERT INTO parent (w,k,tag,body) VALUES (?,?,?,?)', [w, k, tag, body(tag, len)]);
          if (next.parents.has(r.insertId) || model.some((mm, i) => i !== w && mm.parents.has(r.insertId))) throw new Error('FATAL duplicate auto-inc id ' + r.insertId);
          const kids = new Map();
          const nk = rnd(4);
          for (let j = 0; j < nk; j++) {
            const ktag = `c${w}-${++seq}`, klen = LENS[rnd(LENS.length - 2)];
            const [rk] = await c.execute('INSERT INTO child (pid,tag,v) VALUES (?,?,?)', [r.insertId, ktag, body(ktag, klen)]);
            kids.set(rk.insertId, { tag: ktag, len: klen });
          }
          next.parents.set(r.insertId, { k, tag, len, kids });
        } else if (kind < 75) {
          const id = ids[rnd(ids.length)], p = next.parents.get(id), len = LENS[rnd(LENS.length)], k = rnd(1000), tag = `u${w}-${++seq}`;
          await c.execute('UPDATE parent SET k=?, tag=?, body=? WHERE id=?', [k, tag, body(tag, len), id]);
          next.parents.set(id, { k, tag, len, kids: p.kids });
        } else {
          const id = ids[rnd(ids.length)];
          await c.query('DELETE FROM parent WHERE id=?', [id]);
          next.parents.delete(id);
        }
      }
      if (rnd(10) === 0) { await c.query('ROLLBACK'); continue; }
      pending[w] = next;
      await c.query('COMMIT');
      model[w] = next; pending[w] = null; acks++;
    }
  } catch (e) {
    if (alive.v) { console.log('worker', w, 'error while server alive:', e.message); if (String(e.message).startsWith('FATAL')) process.exit(1); pending[w] = null; }
  }
  try { c.destroy(); } catch {}
}
async function readWorker(c, w) {
  const got = { parents: new Map(), ddl: new Map(), idx: false };
  const [ps] = await c.query('SELECT id,k,tag,body FROM parent WHERE w=? ORDER BY id', [w]);
  for (const p of ps) {
    if (p.body !== body(p.tag, p.body.length)) throw new Error('CORRUPT body parent ' + p.id);
    got.parents.set(p.id, { k: p.k, tag: p.tag, len: p.body.length, kids: new Map() });
  }
  const [ks] = await c.query('SELECT c.id,c.pid,c.tag,c.v FROM child c JOIN parent p ON p.id=c.pid WHERE p.w=?', [w]);
  for (const k of ks) { if (k.v !== body(k.tag, k.v.length)) throw new Error('CORRUPT body child ' + k.id); got.parents.get(k.pid).kids.set(k.id, { tag: k.tag, len: k.v.length }); }
  const [ts] = await c.query('SHOW TABLES');
  for (const t of ts) { const n = Object.values(t)[0]; if (n.startsWith(`d_${w}_`)) got.ddl.set(n, true); }
  const [ix] = await c.query('SHOW INDEX FROM parent');
  got.idx = ix.some(r => r.Key_name === `ix_w${w}`);
  return got;
}
const canon = m => JSON.stringify({ p: [...m.parents].sort((a, b) => a[0] - b[0]).map(([id, v]) => [id, v.k, v.tag, v.len, [...v.kids].sort((a, b) => a[0] - b[0]).map(([i, x]) => [i, x.tag, x.len])]), d: [...m.ddl.keys()].sort(), i: m.idx });
async function verify(round) {
  const c = await conn();
  let bad = 0, applied = 0, notApplied = 0;
  for (let w = 0; w < NW; w++) {
    const got = await readWorker(c, w);
    const g = canon(got);
    if (g === canon(model[w])) { if (pending[w]) notApplied++; }
    else if (pending[w] && g === canon(pending[w])) { applied++; model[w] = pending[w]; }
    else {
      bad++;
      const a = JSON.parse(g), b = JSON.parse(canon(model[w]));
      console.log('ROUND', round, 'MISMATCH worker', w, 'got parents', a.p.length, 'ddl', a.d, a.i, 'expected', b.p.length, b.d, b.i, 'hadPending', !!pending[w]);
      const gm = new Map(a.p.map(x => [x[0], JSON.stringify(x)])), em = new Map(b.p.map(x => [x[0], JSON.stringify(x)]));
      for (const [id, v] of em) if (gm.get(id) !== v) { console.log('  expected', v.slice(0, 200), 'got', (gm.get(id) || 'MISSING').slice(0, 200)); break; }
      for (const [id, v] of gm) if (!em.has(id)) { console.log('  unexpected', v.slice(0, 200)); break; }
      model[w] = got;
    }
    pending[w] = null;
  }
  // orphan check + index vs scan
  const [o] = await c.query('SELECT COUNT(*) n FROM child c LEFT JOIN parent p ON p.id=c.pid WHERE p.id IS NULL');
  if (o[0].n != 0) { console.log('ROUND', round, 'ORPHAN children', o[0].n); bad++; }
  const [all] = await c.query('SELECT id,k FROM parent'); const byK = new Map(); for (const r of all) byK.set(r.k, (byK.get(r.k) || 0) + 1);
  let checkedK = 0; for (const [k, n] of byK) { if (checkedK++ > 30) break; const [r] = await c.query('SELECT COUNT(*) n FROM parent WHERE k=?', [k]); if (Number(r[0].n) !== n) { console.log('ROUND', round, 'INDEX mismatch k', k, r[0].n, n); bad++; } }
  await c.end();
  return { bad, applied, notApplied, rows: all.length };
}
function cli(args) { try { return cp.execFileSync(BIN, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, RUSTSQL_PASSWORD: 'auditpass' } }); } catch (e) { return 'EXIT ' + e.status + ' ' + e.stdout + e.stderr; } }
(async () => {
  let srv = await startServer();
  let c = await conn();
  await c.query('CREATE TABLE IF NOT EXISTS parent (id INT AUTO_INCREMENT PRIMARY KEY, w INT, k INT, tag VARCHAR(64), body MEDIUMTEXT, KEY ix_k (k), UNIQUE KEY ux_tag (tag), KEY ix_w (w))');
  await c.query('CREATE TABLE IF NOT EXISTS child (id INT AUTO_INCREMENT PRIMARY KEY, pid INT NOT NULL, tag VARCHAR(64), v TEXT, KEY (pid), FOREIGN KEY (pid) REFERENCES parent(id) ON DELETE CASCADE)');
  await c.end();
  let totalBad = 0;
  for (let r = 1; r <= Number(rounds); r++) {
    const alive = { v: true };
    const ws = []; for (let w = 0; w < NW; w++) ws.push(worker(w, alive));
    const dur = Number(minMs) + rnd(Number(maxMs) - Number(minMs) + 1);
    await new Promise(res => setTimeout(res, dur));
    alive.v = false; srv.kill('SIGKILL'); await exited(srv); await Promise.all(ws);
    const walSz = fs.statSync(dataDir + '/rustsql.wal').size, dbSz = fs.statSync(dataDir + '/rustsql.db').size;
    // second kill during replay: start and kill after a few ms
    if (r % 3 === 0) { const p = cp.spawn(BIN, ['serve', '--port', port, '--user', 'app', '--database', 'app_db', '--data-dir', dataDir], { env: { ...process.env, RUSTSQL_PASSWORD: 'auditpass' } }); await new Promise(res => setTimeout(res, 5 + rnd(120))); p.kill('SIGKILL'); await exited(p); }
    try { srv = await startServer(); } catch (e) { console.log('ROUND', r, 'RESTART FAILED', e.message.slice(0, 1500)); process.exit(1); }
    let v; try { v = await verify(r); } catch (e) { console.log('ROUND', r, 'VERIFY ERROR', e.message); v = { bad: 1 }; }
    totalBad += v.bad;
    let chk = '';
    if (r % 4 === 0 || r === Number(rounds) || v.bad) { srv.kill('SIGKILL'); await exited(srv); chk = cli(['check', '--data-dir', dataDir]).trim().replace(/\s+/g, ' ').slice(0, 300); if (r === Number(rounds)) chk += ' || doctor: ' + cli(['doctor', '--data-dir', dataDir]).trim().replace(/\s+/g, ' ').slice(-400); srv = await startServer(); }
    console.log(`round ${r} ran ${dur}ms acks=${acks} wal=${walSz} db=${dbSz} rows=${v.rows} pendingApplied=${v.applied} pendingLost=${v.notApplied} bad=${v.bad} ${chk}`);
  }
  srv.kill('SIGKILL'); await exited(srv);
  console.log('TOTAL BAD', totalBad);
})().catch(e => { console.log('HARNESS ERROR', e); process.exit(1); });
