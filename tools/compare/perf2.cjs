// node perf2.cjs <rustsql port> [filter regex]   wide query-by-query comparison with MySQL (33984). RELOAD=0 keeps the tables.
// OLD=<port> also runs another build of RustSQL. REPS=<n> repeats each query n times however long it takes, and prints the minima too.
const mysql = require('mysql2/promise');
const N = +(process.env.ROWS || 100000), U = N / 10, O = N * 2;
const rsPort = +process.argv[2], only = process.argv[3] && new RegExp(process.argv[3]);
const servers = [{ label: 'rs', cfg: { host: '127.0.0.1', port: rsPort, user: 'app', password: 'auditpass' } }, { label: 'my', cfg: { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' } }];
if (process.env.OLD) servers.push({ label: 'old', cfg: { ...servers[0].cfg, port: +process.env.OLD } });
const REPS = +(process.env.REPS || 0);
let seed = 7; const rnd = (n) => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) % n; };
const T = 'items';
const Q = [
  // reads by key
  ['r point', () => [`SELECT * FROM items WHERE id=${1 + rnd(N)}`], 400],
  ['r point prepared', () => ['SELECT * FROM items WHERE id=?', [1 + rnd(N)]], 400],
  ['r in list 100', () => [`SELECT id,name FROM items WHERE id IN (${Array.from({ length: 100 }, () => 1 + rnd(N)).join(',')})`], 60],
  ['r sec eq', () => [`SELECT id,name,price FROM items WHERE cat=${rnd(N / 100)}`], 100],
  ['r sec eq count', () => [`SELECT COUNT(*) FROM items WHERE cat=${rnd(N / 100)}`], 100],
  ['r sec range 2%', () => { const a = rnd(9000); return [`SELECT id,name FROM items WHERE price BETWEEN ${a} AND ${a + 200}`]; }, 20],
  ['r sec range+filter', () => { const a = rnd(5000); return [`SELECT id,name FROM items WHERE price BETWEEN ${a} AND ${a + 1000} AND qty=3`]; }, 12],
  ['r sec range agg', () => { const a = rnd(5000); return [`SELECT SUM(qty),COUNT(*) FROM items WHERE price BETWEEN ${a} AND ${a + 1000}`]; }, 12],
  ['r pk range agg', () => { const a = rnd(N / 2); return [`SELECT SUM(price) FROM items WHERE id BETWEEN ${a} AND ${a + 10000}`]; }, 40],
  ['r min max idx', () => ['SELECT MIN(price),MAX(price) FROM items'], 100],
  ['r order pk desc 20', () => ['SELECT id,name FROM items ORDER BY id DESC LIMIT 20'], 100],
  ['r filter order lim', () => [`SELECT id,name,price FROM items WHERE cat=${rnd(N / 100)} ORDER BY price DESC LIMIT 10`], 100],
  ['r filter idx order', () => [`SELECT id,name FROM items WHERE qty=${rnd(20)} ORDER BY price LIMIT 10`], 100],
  ['r keyset page', () => { const a = rnd(N); return [`SELECT id,name,price FROM items WHERE id>${a} ORDER BY id LIMIT 50`]; }, 100],
  // scans
  ['s count', () => ['SELECT COUNT(*) FROM items'], 12],
  ['s filter count', () => ['SELECT COUNT(*) FROM items WHERE qty=7 AND name LIKE \'n1%\''], 12],
  ['s or chain 20', () => [`SELECT COUNT(*) FROM items WHERE ${Array.from({ length: 20 }, (_, i) => `(qty=${i} AND cat<${i * 7})`).join(' OR ')}`], 8],
  ['s in list 200', () => [`SELECT COUNT(*) FROM items WHERE qty+0 IN (${Array.from({ length: 200 }, (_, i) => i * 3).join(',')})`], 8],
  ['s arithmetic', () => ['SELECT SUM(price*qty*(1-0.1)) FROM items'], 8],
  ['s length', () => ['SELECT SUM(LENGTH(note)) FROM items'], 8],
  ['s if', () => ['SELECT SUM(IF(qty>10,price,0)) FROM items'], 8],
  ['s case', () => ['SELECT SUM(CASE WHEN qty<5 THEN 1 WHEN qty<10 THEN 2 ELSE 3 END) FROM items'], 8],
  ['s coalesce', () => ['SELECT COUNT(*) FROM items WHERE COALESCE(note,\'\')<>\'\''], 8],
  ['s upper concat', () => ['SELECT COUNT(*) FROM items WHERE CONCAT(UPPER(name),note) LIKE \'N9%3 x\''], 6],
  ['s substr', () => ['SELECT COUNT(DISTINCT SUBSTRING(name,1,3)) FROM items'], 6],
  ['s round mod', () => ['SELECT SUM(ROUND(price)),SUM(MOD(id,7)),SUM(ABS(qty-10)) FROM items'], 6],
  ['s regexp', () => ['SELECT COUNT(*) FROM items WHERE name REGEXP \'^n[1-3].*7$\''], 5],
  ['s date fn', () => ['SELECT COUNT(*) FROM orders WHERE YEAR(ts)=2024 AND MONTH(ts)=3'], 6],
  ['s date range', () => ['SELECT COUNT(*),SUM(n) FROM orders WHERE ts>=\'2024-03-01\' AND ts<\'2024-04-01\''], 8],
  ['s str_to_date', () => ['SELECT COUNT(*) FROM texts WHERE STR_TO_DATE(d,\'%m/%d/%Y %H:%i:%s\')<\'2024-06-01\''], 6],
  ['s str_to_date names', () => ['SELECT id,STR_TO_DATE(CONCAT(SUBSTRING(d,4,2),\' Mar \',SUBSTRING(d,9,2)),\'%d %b %y\') FROM texts'], 4],
  ['s json_table column', () => ['SELECT COUNT(*),SUM(jt.n) FROM texts t, JSON_TABLE(t.doc,\'$.items[*]\' COLUMNS (sku VARCHAR(10) PATH \'$.sku\', n INT PATH \'$.n\')) jt'], 4],
  ['s json_table long', () => ['SELECT COUNT(*),SUM(a) FROM JSON_TABLE(CONCAT(\'[\',REPEAT(\'{"a":1,"b":"x"},\',50000),\'{"a":2}]\'),\'$[*]\' COLUMNS (a INT PATH \'$.a\', b VARCHAR(5) PATH \'$.b\')) jt'], 4],
  ['s select all', () => ['SELECT * FROM items'], 4],
  ['s select id,note', () => ['SELECT id,note FROM items'], 4],
  ['s select filter 50%', () => ['SELECT id,name,price FROM items WHERE qty<10'], 5],
  // group, sort, distinct
  ['g low card', () => ['SELECT qty,COUNT(*),SUM(price) FROM items GROUP BY qty'], 8],
  ['g high card', () => ['SELECT cat,COUNT(*) c,SUM(price) FROM items GROUP BY cat ORDER BY c DESC,cat LIMIT 10'], 8],
  ['g by string', () => ['SELECT name,COUNT(*) c FROM items GROUP BY name HAVING c>1 ORDER BY c DESC,name LIMIT 20'], 5],
  ['g indexed', () => ['SELECT cat,COUNT(*) FROM items GROUP BY cat'], 8],
  ['g by expr', () => ['SELECT id%100 k,AVG(price) FROM items GROUP BY k'], 6],
  ['g by month', () => ['SELECT YEAR(ts) y,MONTH(ts) m,COUNT(*),SUM(n) FROM orders GROUP BY y,m ORDER BY y,m'], 5],
  ['g distinct agg', () => ['SELECT qty,COUNT(DISTINCT cat) FROM items GROUP BY qty'], 5],
  ['g rollup', () => ['SELECT qty,status,COUNT(*) FROM items i JOIN users u ON u.id=i.owner GROUP BY qty,status WITH ROLLUP'], 5],
  ['g group_concat', () => ['SELECT qty,GROUP_CONCAT(DISTINCT cat ORDER BY cat LIMIT 5) FROM items GROUP BY qty'.replace(' LIMIT 5', '')], 4],
  ['d distinct int', () => ['SELECT DISTINCT cat FROM items'], 8],
  ['d distinct 2 cols', () => ['SELECT DISTINCT qty,owner%10 FROM items'], 6],
  ['d distinct string', () => ['SELECT COUNT(*) FROM (SELECT DISTINCT name FROM items) d'], 4],
  ['o top 100 string', () => ['SELECT id,name FROM items ORDER BY name,id LIMIT 100'], 8],
  ['o top 100 two keys', () => ['SELECT id,name FROM items ORDER BY qty,price DESC LIMIT 100'], 8],
  ['o full sort int', () => ['SELECT id,qty FROM items ORDER BY qty,id'], 4],
  ['o full sort string', () => ['SELECT id,note FROM items ORDER BY note,id'], 3],
  // joins
  ['j point', () => [`SELECT o.id,i.name FROM orders o JOIN items i ON i.id=o.item_id WHERE o.id=${1 + rnd(O)}`], 200],
  ['j user orders', () => [`SELECT o.id,i.name,i.price FROM orders o JOIN items i ON i.id=o.item_id WHERE o.user_id=${1 + rnd(U)} ORDER BY o.id DESC LIMIT 20`], 200],
  ['j limit no sort', () => ['SELECT o.id,i.name FROM orders o JOIN items i ON i.id=o.item_id LIMIT 20'], 50],
  ['j order pk limit', () => ['SELECT o.id,i.name,u.email FROM orders o JOIN items i ON i.id=o.item_id JOIN users u ON u.id=o.user_id ORDER BY o.id DESC LIMIT 20'], 30],
  ['j group 2', () => ['SELECT i.qty,SUM(o.n) FROM orders o JOIN items i ON i.id=o.item_id GROUP BY i.qty'], 5],
  ['j group 3', () => ['SELECT u.status,i.qty,SUM(o.n*i.price) FROM orders o JOIN items i ON i.id=o.item_id JOIN users u ON u.id=o.user_id GROUP BY u.status,i.qty'], 4],
  ['j count 3 filter', () => ['SELECT COUNT(*) FROM orders o JOIN items i ON i.id=o.item_id JOIN users u ON u.id=o.user_id WHERE u.status=\'new\' AND i.qty<5'], 5],
  ['j left group', () => ['SELECT u.id,COUNT(o.id) c FROM users u LEFT JOIN orders o ON o.user_id=u.id GROUP BY u.id ORDER BY c DESC,u.id LIMIT 10'], 5],
  ['j left anti', () => ['SELECT COUNT(*) FROM items i LEFT JOIN orders o ON o.item_id=i.id WHERE o.id IS NULL'], 5],
  ['j selective dim', () => [`SELECT COUNT(*),SUM(o.n) FROM users u JOIN orders o ON o.user_id=u.id WHERE u.email='u${1 + rnd(U)}@example.com'`], 50],
  // subqueries, set operations, windows
  ['q in subquery', () => ['SELECT COUNT(*) FROM items WHERE id IN (SELECT item_id FROM orders WHERE n=3)'], 5],
  ['q not in', () => ['SELECT COUNT(*) FROM items WHERE id NOT IN (SELECT item_id FROM orders)'], 4],
  ['q exists', () => ['SELECT COUNT(*) FROM items i WHERE EXISTS (SELECT 1 FROM orders o WHERE o.item_id=i.id AND o.n>5)'], 4],
  ['q scalar corr 500', () => ['SELECT i.id,(SELECT SUM(n) FROM orders o WHERE o.item_id=i.id) s FROM items i WHERE i.id<=500'], 10],
  ['q derived', () => ['SELECT COUNT(*) FROM (SELECT user_id,SUM(n) s FROM orders GROUP BY user_id) d WHERE s>100'], 5],
  ['q derived join', () => ['SELECT u.status,SUM(d.s) FROM users u JOIN (SELECT user_id,SUM(n) s FROM orders GROUP BY user_id) d ON d.user_id=u.id GROUP BY u.status'], 5],
  ['q cte', () => ['WITH big AS (SELECT * FROM items WHERE price>9000) SELECT cat,COUNT(*) FROM big GROUP BY cat ORDER BY 2 DESC,1 LIMIT 5'], 6],
  ['q > avg', () => ['SELECT COUNT(*) FROM items WHERE price>(SELECT AVG(price) FROM items)'], 6],
  ['q union all', () => ['SELECT COUNT(*) FROM (SELECT id FROM items WHERE qty=1 UNION ALL SELECT id FROM orders WHERE n=1) x'], 6],
  ['q union', () => ['SELECT COUNT(*) FROM (SELECT cat FROM items UNION SELECT user_id FROM orders) x'], 5],
  ['w row_number', () => ['SELECT id,ROW_NUMBER() OVER (PARTITION BY qty ORDER BY price,id) r FROM items WHERE cat<200'], 5],
  ['w running sum', () => ['SELECT id,SUM(n) OVER (PARTITION BY user_id ORDER BY id) s FROM orders WHERE user_id<2000'], 4],
  ['w top per group', () => ['SELECT * FROM (SELECT id,cat,price,ROW_NUMBER() OVER (PARTITION BY cat ORDER BY price DESC,id) r FROM items) x WHERE r<=1 ORDER BY cat LIMIT 50'], 4],
  ['x json extract', () => ['SELECT COUNT(*) FROM users WHERE JSON_EXTRACT(doc,\'$.a.b\')=5'], 6],
  // writes (each is one transaction)
  ['z insert 1', (i, k) => [`INSERT INTO w (v,s) VALUES (${rnd(1e6)},'row ${i}')`], 150],
  ['z insert 1000', () => [`INSERT INTO w (v,s) VALUES ${Array.from({ length: 1000 }, (_, i) => `(${rnd(1e6)},'bulk ${i}')`).join(',')}`], 15],
  ['z update pk', () => [`UPDATE items SET qty=qty WHERE id=${1 + rnd(N)}`], 100],
  ['z update pk real', () => [`UPDATE items SET note='x${rnd(1e6)}' WHERE id=${1 + rnd(N)}`], 100],
  ['z update 1000', () => { const a = rnd(N - 1000); return [`UPDATE items SET owner=owner+0,name=CONCAT('n',${rnd(1e6)}) WHERE id BETWEEN ${a} AND ${a + 999}`]; }, 15],
  ['z upsert', () => [`INSERT INTO cnt (k,c) VALUES (${rnd(1000)},1) ON DUPLICATE KEY UPDATE c=c+1`], 100],
  ['z delete 100', () => { const a = 1 + rnd(20000); return [`DELETE FROM w WHERE v BETWEEN ${a * 40} AND ${a * 40 + 4000} LIMIT 100`]; }, 20],
  ['z insert select', () => ['INSERT INTO w (v,s) SELECT qty,name FROM items WHERE cat<50'], 5],
  // writes of 1000 rows by what has to be kept up to date with them
  ['b update no index', () => { const a = 1 + rnd(N - 1000); return [`UPDATE items SET qty=(qty+1)%20 WHERE id BETWEEN ${a} AND ${a + 999}`]; }, 20],
  ['b update index', () => { const a = 1 + rnd(N - 1000); return [`UPDATE items SET cat=(cat+1)%${N / 100} WHERE id BETWEEN ${a} AND ${a + 999}`]; }, 20],
  ['b update same', () => { const a = 1 + rnd(N - 1000); return [`UPDATE items SET qty=qty WHERE id BETWEEN ${a} AND ${a + 999}`]; }, 20],
  ['b update unique', (i) => [`UPDATE b_uq SET u=u${i % 2 ? '-' : '+'}10000000 WHERE id<=1000`], 20],
  ['b update pk', (i) => [`UPDATE b_pk SET id=id${i % 2 ? '-' : '+'}10000000`], 20],
  ['b insert', () => [`INSERT INTO b_plain (v,s) VALUES ${rows(i => `(${rnd(1e6)},'bulk ${i}')`)}`], 20],
  ['b insert unique', (r) => [`INSERT INTO b_uq (u,s) VALUES ${rows(i => `(${1e6 + r * 1000 + (i * 7919) % 1000},'bulk ${i}')`)}`], 20],
  ['b insert fk', () => [`INSERT INTO b_child (item_id,n) VALUES ${rows(i => `(${1 + rnd(N)},${i})`)}`], 20],
  ['b insert select', () => { const a = 1 + rnd(N - 1000); return [`INSERT INTO b_plain (v,s) SELECT qty,name FROM items WHERE id BETWEEN ${a} AND ${a + 999}`]; }, 20],
  ['b upsert', () => [`INSERT INTO b_cnt (k,c) VALUES ${rows(i => `(${i * 2 + rnd(2)},1)`)} ON DUPLICATE KEY UPDATE c=c+VALUES(c)`], 20],
  ['b delete', (r) => [`DELETE FROM b_del WHERE id BETWEEN ${r * 1000 + 1} AND ${r * 1000 + 1000}`], 20],
];
const rows = (row) => Array.from({ length: 1000 }, (_, i) => row(i)).join(',');
// The tables of the writes of 1000 rows, new for each run.
const bulkTables = async (c) => {
  await c.query('DROP TABLE IF EXISTS b_plain, b_uq, b_pk, b_child, b_parent, b_cnt, b_del');
  await c.query('CREATE TABLE b_plain (id INT AUTO_INCREMENT PRIMARY KEY, v INT, s VARCHAR(40))');
  await c.query('CREATE TABLE b_uq (id INT AUTO_INCREMENT PRIMARY KEY, u INT NOT NULL, s VARCHAR(40), UNIQUE KEY (u))');
  await c.query('CREATE TABLE b_pk (id INT PRIMARY KEY, s VARCHAR(40))');
  await c.query('CREATE TABLE b_parent (id INT PRIMARY KEY)');
  await c.query('INSERT INTO b_parent SELECT id FROM items');
  await c.query('CREATE TABLE b_child (id INT AUTO_INCREMENT PRIMARY KEY, item_id INT NOT NULL, n INT, FOREIGN KEY (item_id) REFERENCES b_parent (id))');
  await c.query('CREATE TABLE b_cnt (k INT PRIMARY KEY, c INT NOT NULL)');
  await c.query('CREATE TABLE b_del (id INT PRIMARY KEY, v INT, s VARCHAR(40), KEY (v))');
  await c.query(`INSERT INTO b_uq (u,s) VALUES ${rows(i => `(${i},'row ${i}')`)}`);
  await c.query(`INSERT INTO b_pk VALUES ${rows(i => `(${i},'row ${i}')`)}`);
  for (let b = 0; b < Math.max(REPS, 20) + 1; b++) await c.query(`INSERT INTO b_del VALUES ${rows(i => `(${b * 1000 + i + 1},${(i * 7919 + b) % 100000},'row ${i}')`)}`);
};
// Dates and documents as text, made by the server when they are missing.
const texts = async (c) => {
  const have = await c.query('SELECT COUNT(*) n FROM texts').then(r => +r[0][0].n, () => 0);
  if (have === N / 2) return;
  await c.query('DROP TABLE IF EXISTS texts');
  await c.query('CREATE TABLE texts (id INT PRIMARY KEY, d VARCHAR(30) NOT NULL, doc JSON NOT NULL)');
  const two = (n) => String(n).padStart(2, '0');
  for (let i = 1; i <= N / 2;) {
    const v = [];
    for (let k = 0; k < 1000; k++, i++) {
      const items = [1, 2, 3].map(j => ({ sku: `s${i % 97}-${j}`, n: (i * j) % 50, price: (i % 1000) / 8 }));
      v.push(`(${i},'${two(i % 12 + 1)}/${two(i % 28 + 1)}/${2022 + i % 4} ${two(i % 24)}:${two(i % 60)}:${two(i * 7 % 60)}','${JSON.stringify({ customer: { id: i, name: `c${i}` }, items })}')`);
    }
    await c.query(`INSERT INTO texts VALUES ${v.join(',')}`);
  }
};
const med = (a) => { a.sort((x, y) => x - y); return a[a.length >> 1]; };
const canon = (r) => { if (!Array.isArray(r)) return 'w' + r.affectedRows; let h = 0; const s = r.map(x => JSON.stringify(x)).sort().join('|'); for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return `${r.length}/${h}`; };
(async () => {
  for (const s of servers) {
    s.c = await mysql.createConnection({ ...s.cfg, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true });
    const c = s.c; const have = await c.query('SELECT COUNT(*) n FROM perf2.items').then(r => +r[0][0].n, () => 0);
    if (process.env.RELOAD === '0' && have === N) { await c.query('USE perf2'); await texts(c); continue; }
    await c.query('DROP DATABASE IF EXISTS perf2'); await c.query('CREATE DATABASE perf2'); await c.query('USE perf2');
    await c.query('CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(60) NOT NULL, status VARCHAR(10) NOT NULL, doc JSON, UNIQUE KEY (email))');
    await c.query('CREATE TABLE items (id INT PRIMARY KEY, cat INT NOT NULL, name VARCHAR(40) NOT NULL, price DECIMAL(10,2) NOT NULL, qty INT NOT NULL, owner INT NOT NULL, note VARCHAR(80), KEY k_cat(cat), KEY k_price(price))');
    await c.query('CREATE TABLE orders (id INT PRIMARY KEY, item_id INT NOT NULL, user_id INT NOT NULL, n INT NOT NULL, ts DATETIME NOT NULL, KEY k_item(item_id), KEY k_user(user_id))');
    await c.query('CREATE TABLE w (id INT AUTO_INCREMENT PRIMARY KEY, v INT, s VARCHAR(40), KEY (v))');
    await c.query('CREATE TABLE cnt (k INT PRIMARY KEY, c INT NOT NULL)');
    seed = 7; const t = Date.now();
    const load = async (tbl, total, row) => { for (let i = 1; i <= total;) { const v = []; for (let k = 0; k < 1000 && i <= total; k++, i++) v.push(row(i)); await c.query(`INSERT INTO ${tbl} VALUES ${v.join(',')}`); } };
    await load('users', U, i => `(${i},'u${i}@example.com','${['new', 'active', 'old', 'gone'][rnd(4)]}','{"a":{"b":${rnd(20)}},"tags":["x","y${rnd(9)}"]}')`);
    await load('items', N, i => `(${i},${rnd(N / 100)},'n${rnd(1e6)}',${rnd(1e6) / 100},${rnd(20)},${1 + rnd(U)},'note ${rnd(1e9)} x')`);
    await load('orders', O, i => `(${i},${1 + rnd(N)},${1 + rnd(U)},${rnd(10)},'202${3 + rnd(3)}-${String(1 + rnd(12)).padStart(2, '0')}-${String(1 + rnd(28)).padStart(2, '0')} ${String(rnd(24)).padStart(2, '0')}:00:00')`);
    console.log(`${s.label}: bulk load ${U + N + O} rows ${((Date.now() - t) / 1000).toFixed(1)}s`);
    await c.query('ANALYZE TABLE users, items, orders');
    await texts(c);
  }
  if (!only || Q.some(([name]) => name.startsWith('b ') && only.test(name))) for (const s of servers) await bulkTables(s.c);
  const out = [];
  for (const [name, gen, usual] of Q) {
    const reps = REPS || usual;
    if (only && !only.test(name)) continue;
    const lat = servers.map(() => []), sig = servers.map(() => ''); let err = '';
    const t0 = Date.now();
    for (let r = 0; r < reps + 1 && !err; r++) {
      const [sql, p] = gen(r);
      for (let turn = 0; turn < servers.length; turn++) {
        const k = (r + turn) % servers.length;
        const c = servers[k].c, t = process.hrtime.bigint();
        try { const [rows] = p ? await c.execute(sql, p) : await c.query(sql); if (r > 0) lat[k].push(Number(process.hrtime.bigint() - t) / 1e6); if (r < 2) sig[k] += canon(rows); } catch (e) { err += `${servers[k].label}: ${e.message.slice(0, 120)} `; }
      }
      if (!REPS && Date.now() - t0 > 8000 && r > 2) break;
    }
    if (err) { console.log(name.padEnd(20), 'ERR', err); continue; }
    const [a, b, old] = lat.map(med); out.push([name, a / b]);
    console.log(name.padEnd(20), a.toFixed(3).padStart(9), b.toFixed(3).padStart(9), (a / b).toFixed(2).padStart(7) + 'x', a / b > 1.1 ? 'SLOWER' : '      ', sig.every(x => x === sig[0]) ? '' : 'RESULTS DIFFER',
      REPS ? `min ${lat.map(l => l[0].toFixed(3)).join(' ')} (${(lat[0][0] / lat[1][0]).toFixed(2)}x)` : '', old ? `old ${old.toFixed(3)} (${(old / b).toFixed(2)}x)` : '');
  }
  console.log('geometric mean', Math.exp(out.reduce((n, x) => n + Math.log(x[1]), 0) / out.length).toFixed(3));
  const slow = out.filter(x => x[1] > 1.1).length; console.log(`${out.length} queries, ${slow} slower than MySQL by more than 10%`);
  process.exit(0);
})().catch(e => { console.error('perf harness failure', e); process.exit(2); });
