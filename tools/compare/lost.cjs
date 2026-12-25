// lost updates: lock a row, plain read of the counter, write read+1; the sum must equal the commits
const mysql=require('mysql2/promise');
const [port,secs='6']=process.argv.slice(2);
const conn=()=>mysql.createConnection({host:'127.0.0.1',port:+port,user:'app',password:'auditpass',database:'app_db'});
(async()=>{ const a=await conn();
 for (const iso of ['REPEATABLE READ','READ COMMITTED']) for (const mode of ['update','forupdate','trigger']) {
  await a.query('DROP TABLE IF EXISTS c,g,o'); await a.query('CREATE TABLE g(id INT PRIMARY KEY,n INT,k INT,KEY(k))'); await a.query('CREATE TABLE c(id INT PRIMARY KEY,v INT,pad VARCHAR(50),KEY(v))');
  await a.query('CREATE TABLE o(id INT AUTO_INCREMENT PRIMARY KEY,g INT,v INT)');
  await a.query("CREATE TRIGGER tr BEFORE INSERT ON o FOR EACH ROW SET NEW.v=(SELECT v FROM c WHERE id=NEW.g)");
  for(let i=0;i<4;i++){await a.query('INSERT INTO g VALUES(?,0,?)',[i,i]);await a.query("INSERT INTO c VALUES(?,0,'x')",[i]);}
  let ok=0,err={},stop=Date.now()+secs*1000/6;
  await Promise.all(Array.from({length:16},async(_,w)=>{const c=await conn();await c.query('SET SESSION TRANSACTION ISOLATION LEVEL '+iso);
   while(Date.now()<stop){const i=(w+ok)%4; try{await c.query('BEGIN');
     await c.query(mode==='forupdate'?'SELECT n FROM g WHERE id=? FOR UPDATE':'UPDATE g SET n=n+1 WHERE k=?',[i]);
     let v; if(mode==='trigger'){const[r]=await c.query('INSERT INTO o(g) VALUES(?)',[i]);[[{v}]]=await c.query('SELECT v FROM o WHERE id=?',[r.insertId]);}
     else [[{v}]]=await c.query('SELECT v FROM c WHERE id=?',[i]);
     await c.query('UPDATE c SET v=? WHERE id=?',[v+1,i]);await c.query('COMMIT');ok++;}catch(e){err[e.code||e.message]=(err[e.code||e.message]||0)+1;await c.query('ROLLBACK').catch(()=>{});}}
   await c.end();}));
  const [[{s}]]=await a.query('SELECT SUM(v) s FROM c'); console.log(iso,mode,'commits',ok,'lost',ok-Number(s),JSON.stringify(err));}
 await a.end();})().catch(e=>{console.error(e);process.exit(1)});
