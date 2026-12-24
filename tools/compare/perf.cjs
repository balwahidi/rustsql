// node perf.cjs <label:port:user:password> [...more servers]   Same workload on each server, alternating per query.
const mysql = require('mysql2/promise');
const N = +(process.env.ROWS || 100000), M = N / 5;
const servers = process.argv.slice(2).map(s => { const [label, port, user, password] = s.split(':'); return { label, cfg: { host: '127.0.0.1', port: +port, user, password: password || '' } }; });
const pct = (a, p) => a[Math.min(a.length - 1, Math.floor(a.length * p))];
let seed = 7; const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
const Q = [
  ['pk point', () => [`SELECT * FROM items WHERE id=${1 + rnd(N)}`], 1500],
  ['pk point prepared', () => ['SELECT * FROM items WHERE id=?', [1 + rnd(N)]], 1500],
  ['sec idx eq (~100 rows)', () => [`SELECT id,name,price FROM items WHERE cat=${rnd(N / 100)}`], 400],
  ['range 1000 by pk', () => { const s = 1 + rnd(N - 1000); return [`SELECT id,price FROM items WHERE id BETWEEN ${s} AND ${s + 999}`]; }, 200],
  ['order by idx limit 20', () => [`SELECT id,name FROM items ORDER BY price DESC LIMIT 20`], 200],
  ['deep offset 50000', () => [`SELECT id FROM items ORDER BY id LIMIT 20 OFFSET ${N / 2}`], 40],
  ['full scan LIKE %x%', () => [`SELECT COUNT(*) FROM items WHERE name LIKE '%77%'`], 12],
  ['full scan sum/avg', () => [`SELECT SUM(price),AVG(qty) FROM items`], 12],
  ['group by low card', () => [`SELECT qty,COUNT(*),SUM(price) FROM items GROUP BY qty`], 12],
  ['group by high card', () => [`SELECT cat,COUNT(*) c,SUM(price) FROM items GROUP BY cat ORDER BY c DESC,cat LIMIT 10`], 12],
  ['join pk + filter', () => [`SELECT o.id,i.name FROM orders o JOIN items i ON i.id=o.item_id WHERE o.cust=${rnd(500)}`], 200],
  ['join full + group', () => [`SELECT i.qty,SUM(o.n) FROM orders o JOIN items i ON i.id=o.item_id GROUP BY i.qty`], 8],
  ['sort non-indexed', () => [`SELECT id,name FROM items ORDER BY name LIMIT 100`], 8],
  ['big sort full result', () => [`SELECT id,note FROM items ORDER BY note,id`], 3],
  ['NOT IN subquery', () => [`SELECT COUNT(*) FROM items WHERE id NOT IN (SELECT item_id FROM orders)`], 5],
  ['correlated EXISTS', () => [`SELECT COUNT(*) FROM items i WHERE EXISTS (SELECT 1 FROM orders o WHERE o.item_id=i.id AND o.n>5)`], 5],
  ['correlated scalar x500', () => [`SELECT i.id,(SELECT SUM(n) FROM orders o WHERE o.item_id=i.id) s FROM items i WHERE i.id<=500`], 10],
  ['window rank', () => [`SELECT id,RANK() OVER (PARTITION BY cat ORDER BY price) r FROM items WHERE cat<50`], 8],
  ['count distinct', () => [`SELECT COUNT(DISTINCT cat) FROM items`], 8],
];
const canon = (r) => { let h = 0; const s = r.map(x => JSON.stringify(x)).sort().join('|'); for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return `${r.length}/${h}`; };
(async () => {
  for (const s of servers) {
    s.c = await mysql.createConnection({ ...s.cfg, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
    await s.c.query('DROP DATABASE IF EXISTS perfdb').catch(() => {}); await s.c.query('CREATE DATABASE perfdb'); await s.c.query('USE perfdb');
    await s.c.query('CREATE TABLE items (id INT PRIMARY KEY, cat INT NOT NULL, name VARCHAR(40) NOT NULL, price DECIMAL(10,2) NOT NULL, qty INT NOT NULL, note VARCHAR(80), KEY k_cat(cat), KEY k_price(price))');
    await s.c.query('CREATE TABLE orders (id INT PRIMARY KEY, item_id INT NOT NULL, cust INT NOT NULL, n INT NOT NULL, KEY k_item(item_id), KEY k_cust(cust))');
    seed = 7; let t = process.hrtime.bigint();
    const load = async (tbl, total, row, per) => { for (let i = 1; i <= total;) { if ((i - 1) % (per * 20) === 0) { if (i > 1) await s.c.query('COMMIT'); await s.c.query('BEGIN'); } const v = []; for (let k = 0; k < per && i <= total; k++, i++) v.push(row(i)); await s.c.query(`INSERT INTO ${tbl} VALUES ${v.join(',')}`); } await s.c.query('COMMIT'); };
    await load('items', N, i => `(${i},${rnd(N / 100)},'n${rnd(1e6)}',${rnd(1e6) / 100},${rnd(20)},'note ${rnd(1e9)} x')`, 50);
    await load('orders', M, i => `(${i},${1 + rnd(N)},${rnd(500)},${rnd(10)})`, 100);
    console.log(`${s.label}: load ${N + M} rows ${(Number(process.hrtime.bigint() - t) / 1e9).toFixed(2)}s`);
    const a = await s.c.query('ANALYZE TABLE items, orders').catch(e => console.log(s.label, 'ANALYZE', e.message));
  }
  console.log(['query'.padEnd(24), ...servers.map(s => (s.label + ' p50/p99 ms').padEnd(24)), 'ratio', 'same result'].join(' '));
  for (const [name, gen, reps] of Q) { if ((process.env.SKIP || '').split(',').includes(name) || (process.env.ONLY && !process.env.ONLY.split(',').includes(name))) continue;
    const lat = servers.map(() => []), sig = servers.map(() => ''); let err = '';
    for (let r = 0; r < reps && !err; r++) {
      const [sql, p] = gen();
      for (let k = 0; k < servers.length; k++) {
        const s = servers[k], t = process.hrtime.bigint();
        try { const [rows] = p ? await s.c.execute(sql, p) : await s.c.query(sql); lat[k].push(Number(process.hrtime.bigint() - t) / 1e6); if (r < 3) sig[k] += canon(rows); } catch (e) { err = `${s.label}: ${e.message}`; break; }
        if (lat[k].reduce((x, y) => x + y, 0) > 15000) reps_break = true;
      }
      if (lat.some(l => l.length && l.reduce((x, y) => x + y, 0) > 6000)) break;
    }
    if (err) { console.log(name.padEnd(24), 'ERR', err); continue; }
    lat.forEach(l => l.sort((a, b) => a - b));
    const p50 = lat.map(l => pct(l, .5));
    console.log([name.padEnd(24), ...lat.map(l => `${pct(l, .5).toFixed(3)} / ${pct(l, .99).toFixed(3)}`.padEnd(24)), (p50[0] / p50[p50.length - 1]).toFixed(2) + 'x', sig.every(x => x === sig[0]) ? 'yes' : 'NO'].join(' '));
  }
  for (const conc of process.env.ONLY ? [] : [1, 8, 32]) for (const s of servers) {
    const cs = await Promise.all(Array.from({ length: conc }, async () => mysql.createConnection({ ...s.cfg, database: 'perfdb' })));
    const L = []; const end = Date.now() + 3000;
    await Promise.all(cs.map(async (c, w) => { let i = w; while (Date.now() < end) { const t = process.hrtime.bigint(); const id = 1 + ((i += conc) * 7919) % N; await c.query(`UPDATE items SET qty=qty+1 WHERE id=${id}`); L.push(Number(process.hrtime.bigint() - t) / 1e6); } }));
    L.sort((a, b) => a - b); console.log(`durable update c=${conc} ${s.label}: ${(L.length / 3).toFixed(0)} tps p50 ${pct(L, .5).toFixed(2)} p99 ${pct(L, .99).toFixed(2)} ms`);
    cs.forEach(c => c.destroy());
  }
  for (const s of servers) s.c.destroy();
})().catch(e => { console.error('perf harness failure', e); process.exit(2); });
let reps_break = false;
