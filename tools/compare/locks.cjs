// Isolation / locking semantics, one scenario per arg. node locks.cjs <rustsql|mysql> <case>
const { conn, q, sleep, setup, done, target } = require('./locks_lib.cjs');
const which = process.argv[3];
const L = { limit: 8000 };
async function pair(n = 2) {
  const r = [];
  for (let i = 0; i < n; i++) { const c = await conn(String.fromCharCode(65 + i)); await q(c, 'SET SESSION innodb_lock_wait_timeout = 3', { quiet: true }); r.push(c); }
  return r;
}
// run p2 while A holds something, then finish A; prints whether B had to wait
async function blocked(B, sql, finish) {
  let settled = false;
  const p = q(B, sql, L).then((r) => { settled = true; return r; });
  await sleep(500);
  console.log(`      (B ${settled ? 'did NOT block' : 'is blocked'})`);
  await finish();
  return p;
}
const base = ['CREATE TABLE t (id INT PRIMARY KEY, v INT, u VARCHAR(10), UNIQUE KEY uu (u))', "INSERT INTO t VALUES (1,10,'a'),(2,20,'b')"];
const cases = {
  async insel() {  // INSERT ... SELECT / UPDATE JOIN / UPDATE subquery under REPEATABLE READ: current vs snapshot read
    const a = await setup(['CREATE TABLE src (id INT PRIMARY KEY, v INT)', 'INSERT INTO src VALUES (1,1)',
      'CREATE TABLE dst (id INT PRIMARY KEY, v INT)', 'CREATE TABLE acc (id INT PRIMARY KEY, v INT)', 'INSERT INTO acc VALUES (1,0),(2,0),(3,0)']);
    const [A, B] = await pair();
    await q(A, 'BEGIN'); await q(A, 'SELECT * FROM src');
    await q(B, 'UPDATE src SET v=2 WHERE id=1'); await q(B, 'INSERT INTO src VALUES (2,7)');
    await q(A, 'INSERT INTO dst SELECT * FROM src', L);
    await q(A, 'UPDATE acc a JOIN src s ON s.id=a.id SET a.v=s.v', L);
    await q(A, 'UPDATE acc SET v=v+100 WHERE id=3 AND EXISTS (SELECT 1 FROM src WHERE id=2)', L);
    await q(A, 'DELETE FROM acc WHERE id IN (SELECT id FROM src WHERE v=2)', L);
    await q(A, 'COMMIT');
    await q(a, 'SELECT * FROM dst ORDER BY id'); await q(a, 'SELECT * FROM acc ORDER BY id');
    await done(a);
  },
  async snapstart() { // when does RR take its snapshot; own-write visibility; locking read does not pin
    const a = await setup(base);
    const [A, B] = await pair();
    await q(A, 'BEGIN'); await q(B, "UPDATE t SET v=11 WHERE id=1"); await q(A, 'SELECT id,v FROM t ORDER BY id');
    await q(A, 'COMMIT');
    await q(A, 'BEGIN'); await q(A, 'SELECT v FROM t WHERE id=2 FOR UPDATE'); await q(B, "UPDATE t SET v=12 WHERE id=1"); await q(A, 'SELECT id,v FROM t ORDER BY id');
    await q(B, "UPDATE t SET v=13 WHERE id=1"); await q(A, 'SELECT id,v FROM t ORDER BY id'); await q(A, 'SELECT id,v FROM t ORDER BY id FOR SHARE');
    await q(A, 'UPDATE t SET v=v+1 WHERE id=1'); await q(A, 'SELECT id,v FROM t ORDER BY id'); await q(A, 'COMMIT');
    await q(A, 'BEGIN'); await q(A, 'SELECT * FROM t WHERE id=1'); await q(B, 'DELETE FROM t WHERE id=2'); await q(B, "INSERT INTO t VALUES (3,30,'c')");
    await q(A, 'SELECT id,v FROM t ORDER BY id'); await q(A, 'UPDATE t SET v=v+1'); await q(A, 'SELECT id,v FROM t ORDER BY id'); await q(A, 'COMMIT');
    await done(a);
  },
  async savepoint() { // row locks survive ROLLBACK TO SAVEPOINT in InnoDB
    const a = await setup(base);
    const [A, B] = await pair();
    await q(A, 'BEGIN'); await q(A, 'SAVEPOINT s'); await q(A, 'UPDATE t SET v=99 WHERE id=1'); await q(A, 'ROLLBACK TO SAVEPOINT s');
    await blocked(B, 'UPDATE t SET v=v+1 WHERE id=1', () => q(A, 'COMMIT'));
    await q(a, 'SELECT id,v FROM t ORDER BY id');
    console.log('-- SELECT FOR UPDATE taken before savepoint stays after rollback-to');
    await q(A, 'BEGIN'); await q(A, 'SELECT v FROM t WHERE id=2 FOR UPDATE'); await q(A, 'SAVEPOINT s'); await q(A, 'UPDATE t SET v=1 WHERE id=1'); await q(A, 'ROLLBACK TO s');
    await blocked(B, 'UPDATE t SET v=v+1 WHERE id=2', () => q(A, 'COMMIT'));
    await done(a);
  },
  async uniq() { // unique key vs uncommitted delete / update / insert, including case-insensitive collation
    const a = await setup([...base, 'CREATE TABLE ci (id INT PRIMARY KEY, n VARCHAR(10) COLLATE utf8mb4_0900_ai_ci UNIQUE)',
      'CREATE TABLE pf (id INT PRIMARY KEY, n VARCHAR(20), UNIQUE KEY p (n(3)))', 'CREATE TABLE fx (id INT PRIMARY KEY, n VARCHAR(20), UNIQUE KEY f ((lower(n))))']);
    const [A, B] = await pair();
    console.log('-- delete then insert same unique value'); await q(A, 'BEGIN'); await q(A, 'DELETE FROM t WHERE id=1');
    await blocked(B, "INSERT INTO t VALUES (5,50,'a')", () => q(A, 'COMMIT'));
    console.log('-- update unique away then insert old value'); await q(A, 'BEGIN'); await q(A, "UPDATE t SET u='z' WHERE id=2");
    await blocked(B, "INSERT INTO t VALUES (6,60,'b')", () => q(A, 'COMMIT'));
    console.log('-- uncommitted insert vs insert, ci collation'); await q(A, 'BEGIN'); await q(A, "INSERT INTO ci VALUES (1,'abc')");
    await blocked(B, "INSERT INTO ci VALUES (2,'ABC')", () => q(A, 'COMMIT')); await q(a, 'SELECT * FROM ci');
    console.log('-- prefix unique'); await q(A, 'BEGIN'); await q(A, "INSERT INTO pf VALUES (1,'abcdef')");
    await blocked(B, "INSERT INTO pf VALUES (2,'abczzz')", () => q(A, 'COMMIT')); await q(a, 'SELECT * FROM pf');
    console.log('-- functional unique'); await q(A, 'BEGIN'); await q(A, "INSERT INTO fx VALUES (1,'Hello')");
    await blocked(B, "INSERT INTO fx VALUES (2,'HELLO')", () => q(A, 'COMMIT')); await q(a, 'SELECT * FROM fx');
    console.log('-- functional unique via UPDATE'); await q(a, "INSERT INTO fx VALUES (3,'x'),(4,'y')");
    await q(A, 'BEGIN'); await q(A, "UPDATE fx SET n='Same' WHERE id=3");
    await blocked(B, "UPDATE fx SET n='SAME' WHERE id=4", () => q(A, 'COMMIT')); await q(a, 'SELECT * FROM fx ORDER BY id');
    await done(a);
  },
  async current() { // UPDATE/DELETE whose WHERE only matches through another tx's uncommitted change
    const a = await setup(['CREATE TABLE j (id INT PRIMARY KEY, st VARCHAR(10), KEY(st))', "INSERT INTO j VALUES (1,'new'),(2,'done')"]);
    const [A, B] = await pair();
    await q(A, 'BEGIN'); await q(A, "UPDATE j SET st='new' WHERE id=2");
    await blocked(B, "UPDATE j SET st='taken' WHERE st='new'", () => q(A, 'COMMIT'));
    await q(a, 'SELECT * FROM j ORDER BY id');
    console.log('-- same for SELECT ... FOR UPDATE');
    await q(a, "UPDATE j SET st='done' WHERE id=2");
    await q(A, 'BEGIN'); await q(A, "UPDATE j SET st='new' WHERE id=2");
    await blocked(B, "SELECT * FROM j WHERE st='new' FOR UPDATE", () => q(A, 'COMMIT'));
    await done(a);
  },
  async aggfu() { // FOR UPDATE with aggregate / join must lock
    const a = await setup(base);
    const [A, B] = await pair();
    for (const sql of ['SELECT SUM(v) FROM t FOR UPDATE', 'SELECT COUNT(*) FROM t WHERE v>0 FOR UPDATE', 'SELECT x.v FROM t x JOIN t y ON x.id=y.id WHERE x.id=1 FOR UPDATE',
      'SELECT DISTINCT v FROM t FOR SHARE', 'WITH c AS (SELECT 1 one) SELECT t.v FROM t, c WHERE t.id=1 FOR UPDATE', 'SELECT v FROM t WHERE u=\'a\' FOR UPDATE', '(SELECT v FROM t WHERE id=1 FOR UPDATE)']) {
      await q(A, 'BEGIN', { quiet: true }); await q(A, sql);
      await blocked(B, 'UPDATE t SET v=v+1 WHERE id=1', () => q(A, 'COMMIT', { quiet: true }));
    }
    await done(a);
  },
  async deadlocks() { // S->X upgrade, 3-way, unique-key, FK-ish cycles all resolve with 1213 and no hang
    const a = await setup(['CREATE TABLE d (id INT PRIMARY KEY, v INT, u INT UNIQUE)', 'INSERT INTO d VALUES (1,0,1),(2,0,2),(3,0,3)']);
    const [A, B, C] = await pair(3);
    console.log('-- S->X upgrade'); await q(A, 'BEGIN'); await q(B, 'BEGIN');
    await q(A, 'SELECT * FROM d WHERE id=1 FOR SHARE'); await q(B, 'SELECT * FROM d WHERE id=1 FOR SHARE');
    let p = q(A, 'UPDATE d SET v=1 WHERE id=1', L); await sleep(200); await q(B, 'UPDATE d SET v=2 WHERE id=1', L); await p;
    await q(A, 'ROLLBACK', { quiet: true }); await q(B, 'ROLLBACK', { quiet: true });
    console.log('-- 3 way'); for (const [c, i] of [[A, 1], [B, 2], [C, 3]]) { await q(c, 'BEGIN', { quiet: true }); await q(c, `UPDATE d SET v=v+1 WHERE id=${i}`); }
    const p1 = q(A, 'UPDATE d SET v=v+1 WHERE id=2', L); await sleep(200); const p2 = q(B, 'UPDATE d SET v=v+1 WHERE id=3', L); await sleep(200);
    const p3 = q(C, 'UPDATE d SET v=v+1 WHERE id=1', L); await Promise.all([p1, p2, p3].map(async (x, i) => { await x; await q([A, B, C][i], 'COMMIT', { quiet: true }); }));
    console.log('-- unique keys crossed'); await q(A, 'BEGIN'); await q(B, 'BEGIN');
    await q(A, 'INSERT INTO d VALUES (10,0,100)'); await q(B, 'INSERT INTO d VALUES (11,0,101)');
    p = q(A, 'INSERT INTO d VALUES (12,0,101)', L); await sleep(200); await q(B, 'INSERT INTO d VALUES (13,0,100)', L); await p;
    await q(A, 'ROLLBACK', { quiet: true }); await q(B, 'ROLLBACK', { quiet: true });
    await done(a);
  },
  async kill() { // KILL QUERY / KILL CONNECTION / disconnect while waiting or holding
    const a = await setup(base);
    const [A, B, K] = await pair(3);
    await q(B, 'SET SESSION innodb_lock_wait_timeout = 30', { quiet: true });
    const id = async (c) => (await q(c, 'SELECT CONNECTION_ID() i', { quiet: true })).rows[0].i;
    const idB = await id(B), idA = await id(A);
    console.log('-- KILL QUERY on row lock wait'); await q(A, 'BEGIN'); await q(A, 'UPDATE t SET v=1 WHERE id=1');
    await q(B, 'BEGIN'); await q(B, 'UPDATE t SET v=5 WHERE id=2');
    await blocked(B, 'UPDATE t SET v=2 WHERE id=1', () => q(K, `KILL QUERY ${idB}`));
    await q(B, 'SELECT id,v FROM t ORDER BY id'); await q(B, 'ROLLBACK'); await q(A, 'ROLLBACK');
    console.log('-- KILL QUERY on table lock wait'); await q(A, 'LOCK TABLES t WRITE');
    await blocked(B, 'SELECT * FROM t', () => q(K, `KILL QUERY ${idB}`));
    await blocked(B, 'LOCK TABLES t READ', () => q(K, `KILL QUERY ${idB}`));
    await blocked(B, 'ALTER TABLE t ADD COLUMN zz INT', () => q(K, `KILL QUERY ${idB}`));
    await q(B, 'SELECT 1', L);
    console.log('-- KILL holder of table locks releases them'); await blocked(B, 'SELECT COUNT(*) c FROM t', () => q(K, `KILL ${idA}`));
    console.log('-- disconnect holding row locks'); const D = await conn('D'); await q(D, 'BEGIN'); await q(D, 'UPDATE t SET v=77 WHERE id=1');
    await blocked(B, 'UPDATE t SET v=v+1 WHERE id=1', async () => { D.destroy(); });
    console.log('-- KILL idle holder of row locks'); const E = await conn('E'); await q(E, 'BEGIN'); await q(E, 'UPDATE t SET v=88 WHERE id=1'); const idE = await id(E);
    await blocked(B, 'UPDATE t SET v=v+1 WHERE id=1', () => q(K, `KILL ${idE}`));
    await q(a, 'SELECT id,v FROM t ORDER BY id');
    await done(a);
  },
  async skip() { // SKIP LOCKED / NOWAIT / autocommit=0
    const a = await setup(['CREATE TABLE j (id INT PRIMARY KEY, st VARCHAR(10), KEY(st))', "INSERT INTO j VALUES (1,'n'),(2,'n'),(3,'n'),(4,'n')"]);
    const [A, B] = await pair();
    await q(A, 'SET autocommit=0'); await q(B, 'BEGIN');
    await q(A, "SELECT id FROM j WHERE st='n' ORDER BY id LIMIT 2 FOR UPDATE SKIP LOCKED");
    await q(B, "SELECT id FROM j WHERE st='n' ORDER BY id LIMIT 2 FOR UPDATE SKIP LOCKED");
    await q(B, 'SELECT id FROM j WHERE id=1 FOR UPDATE NOWAIT');
    await q(B, "SELECT id FROM j ORDER BY id FOR UPDATE SKIP LOCKED");
    await q(B, "SELECT COUNT(*) FROM j FOR UPDATE SKIP LOCKED");
    await q(B, "SELECT a.id FROM j a JOIN j b ON a.id=b.id ORDER BY a.id FOR UPDATE SKIP LOCKED");
    await q(B, "SELECT COUNT(*) FROM j FOR UPDATE NOWAIT");
    await q(A, 'COMMIT'); await q(B, 'COMMIT');
    await done(a);
  },
  async ddlsnap() { // TRUNCATE/DROP/ALTER against an open snapshot, and staleness of other sessions after ALTER
    const a = await setup(base);
    const [A, B] = await pair();
    await q(A, 'BEGIN'); await q(A, 'SELECT * FROM t ORDER BY id');
    await q(B, 'TRUNCATE TABLE t', L); await q(B, 'DROP TABLE t', L);
    await q(A, 'SELECT * FROM t ORDER BY id'); await q(A, 'COMMIT');
    console.log('-- prepared statements / plan cache across ALTER');
    const exec = async (c, s, p = []) => { try { const [r, f] = await c.execute(s, p); console.log('  ', c.label, s, JSON.stringify(r), f && f.map(x => x.name).join(',')); } catch (e) { console.log('  ', c.label, s, 'ERR', e.errno, e.message); } };
    await exec(A, 'SELECT * FROM t WHERE id=?', [1]); await exec(A, 'UPDATE t SET v=v+1 WHERE id=?', [1]); await exec(A, 'INSERT INTO t VALUES (?,?,?)', [7, 7, 'g']);
    await q(B, 'ALTER TABLE t DROP COLUMN v', L); await q(B, "ALTER TABLE t ADD COLUMN w INT DEFAULT 5 FIRST", L);
    await exec(A, 'SELECT * FROM t WHERE id=?', [1]); await exec(A, 'UPDATE t SET v=v+1 WHERE id=?', [1]); await exec(A, 'INSERT INTO t VALUES (?,?,?)', [8, 8, 'h']);
    await q(A, 'SELECT * FROM t WHERE id=8'); await q(A, 'UPDATE t SET u=\'hh\' WHERE id=8'); await q(A, 'SELECT * FROM t ORDER BY id');
    await q(B, 'DROP TABLE t', L); await q(B, "CREATE TABLE t (u VARCHAR(10), id INT PRIMARY KEY)", L); await q(B, "INSERT INTO t VALUES ('q',1)", L);
    await exec(A, 'SELECT * FROM t WHERE id=?', [1]); await q(A, 'SELECT * FROM t WHERE id=1'); await q(A, "UPDATE t SET u='r' WHERE id=1"); await q(A, 'SELECT * FROM t WHERE id=1');
    await done(a);
  },
};
cases[which]();
