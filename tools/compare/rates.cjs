// node rates.cjs <rustsql port> [filter regex]   statements per second with many connections, next to MySQL (33984).
// CONNS=1,8,32 ROUNDS=9 MS=1500. OLD=<port> also runs another build of RustSQL. BIG=<n> fills the table of the inserts first.
const mysql = require('mysql2/promise');
const rs = { host: '127.0.0.1', port: +process.argv[2], user: 'app', password: 'auditpass' };
const only = new RegExp(process.argv[3] || '.');
const servers = [['rs', rs], ['my', { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' }]];
if (process.env.OLD) servers.push(['old', { ...rs, port: +process.env.OLD }]);
const CONNS = (process.env.CONNS || '1,8,32').split(',').map(Number), ROUNDS = +(process.env.ROUNDS || 9), MS = +(process.env.MS || 1500), BIG = +(process.env.BIG || 0), N = 100000;
const rnd = (n) => 1 + Math.floor(Math.random() * n);
const KINDS = {
  select: () => `SELECT * FROM t WHERE id=${rnd(N)}`,
  update: () => `UPDATE t SET v=v+1 WHERE id=${rnd(N)}`,
  insert: () => `INSERT INTO w (v,s) VALUES (${rnd(1e6)},'some text')`,
};
const fill = async (c, table, total) => {
  for (let done = 0; done < total; done += 5000) await c.query(`INSERT INTO ${table} (v,s) VALUES ${Array.from({ length: 5000 }, () => `(${rnd(1e6)},'row ${rnd(1e6)}')`).join(',')}`);
};
const med = (a) => [...a].sort((x, y) => x - y)[a.length >> 1];
const round = async (pool, conns, sql) => {
  const end = Date.now() + MS, t = process.hrtime.bigint(); let n = 0;
  await Promise.all(pool.slice(0, conns).map(async (c) => { while (Date.now() < end) { await c.query(sql()); n++; } }));
  return n / (Number(process.hrtime.bigint() - t) / 1e9);
};
(async () => {
  const most = Math.max(...CONNS), pools = [];
  for (const [, cfg] of servers) {
    const c = await mysql.createConnection(cfg);
    for (const q of ['DROP DATABASE IF EXISTS rates', 'CREATE DATABASE rates', 'USE rates', 'CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, v INT, s VARCHAR(40))', 'CREATE TABLE w (id INT AUTO_INCREMENT PRIMARY KEY, v INT, s VARCHAR(40), KEY (v))']) await c.query(q);
    await fill(c, 't', N); await fill(c, 'w', BIG); await c.end();
    pools.push(await Promise.all(Array.from({ length: most }, () => mysql.createConnection({ ...cfg, database: 'rates' }))));
  }
  for (const [kind, sql] of Object.entries(KINDS)) {
    if (!only.test(kind)) continue;
    for (const conns of CONNS) {
      const rates = servers.map(() => []);
      for (let r = 0; r <= ROUNDS; r++) for (let turn = 0; turn < servers.length; turn++) {
        const k = (r + turn) % servers.length, rate = await round(pools[k], conns, sql);
        if (r) rates[k].push(rate);
      }
      const m = rates.map(med);
      console.log(kind.padEnd(8), String(conns).padStart(3), servers.map(([l], k) => `${l} ${m[k].toFixed(0).padStart(6)} (max ${Math.max(...rates[k]).toFixed(0)})`).join('  '), ' rate to MySQL', (m[0] / m[1]).toFixed(2), m[2] ? `old ${(m[2] / m[1]).toFixed(2)}` : '');
    }
  }
  process.exit(0);
})().catch(e => { console.error(e); process.exit(2); });
