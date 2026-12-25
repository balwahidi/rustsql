// Writes the answers of MySQL into the files of tests/data/answers, which tests/audit_answers.rs
// replays on RustSQL. Usage: node record.cjs [--port 34100 [--prune]] file.txt ...
//
// A file holds one statement per line. The lines after it are its answer: `= ` and the cells of a row,
// or `! ` and an error. With --port the statements also run on that RustSQL, and those that differ are
// printed; --prune leaves them out of the file.
const fs = require('fs');
const mysql = require('mysql2/promise');

const args = process.argv.slice(2);
const at = args.indexOf('--port');
const port = at < 0 ? null : Number(args.splice(at, 2)[1]);
const prune = args.includes('--prune');
const files = args.filter((a) => a !== '--prune');

const DATABASE = 'answers';
const MYSQL = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' };
const RUSTSQL = { host: '127.0.0.1', port, user: 'app', password: 'auditpass' };

function cell(field) {
  const bytes = field.buffer();
  if (bytes === null) return 'NULL';
  const text = bytes.toString('utf8');
  const plain = Buffer.from(text, 'utf8').equals(bytes) && !/[\x00-\x1f\x7f]/.test(text);
  return plain ? text : `x'${bytes.toString('hex')}'`;
}

async function run(target, statements) {
  const c = await mysql.createConnection({
    ...target,
    charset: 'utf8mb4_0900_ai_ci',
    // The client of the test does not set this mode either.
    flags: ['-IGNORE_SPACE'],
    rowsAsArray: true,
    typeCast: cell,
  });
  await c.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
  await c.query(`CREATE DATABASE ${DATABASE}`);
  await c.query(`USE ${DATABASE}`);
  const answers = [];
  for (const sql of statements) {
    try {
      const [rows, fields] = await c.query(sql);
      answers.push(fields ? rows.map((row) => `= ${row.join(' | ')}`) : []);
    } catch (e) {
      if (!e.sqlState) throw e;
      const message = e.sqlMessage.replace(
        /[\x00-\x1f\x7f]/g,
        (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`,
      );
      answers.push([`! ${e.errno} ${e.sqlState} ${message}`]);
    }
  }
  await c.query(`DROP DATABASE ${DATABASE}`);
  await c.end();
  return answers;
}

// RustSQL's error for a number out of range does not say in which expression.
const known = (answer) => answer.map((l) => (l.startsWith('! 1690 ') ? l.replace(/ in '.*/, '') : l)).join('\n');

(async () => {
  for (const file of files) {
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    const kept = lines.filter((l) => l.trim() && !/^[=!] ?/.test(l));
    let statements = kept.filter((l) => !l.startsWith('#'));
    let answers = await run(MYSQL, statements);
    while (port) {
      const ours = await run(RUSTSQL, statements);
      const differs = statements.map((_, i) => known(ours[i]) !== known(answers[i]));
      statements.forEach((sql, i) => {
        if (differs[i]) console.log(`${sql}\n  MySQL   ${answers[i].join('\n          ')}\n  RustSQL ${ours[i].join('\n          ')}`);
      });
      if (!prune || !differs.includes(true)) break;
      statements = statements.filter((_, i) => !differs[i]);
      answers = await run(MYSQL, statements);
    }
    const out = [];
    const comments = kept.filter((l) => l.startsWith('#'));
    out.push(...comments);
    statements.forEach((sql, i) => out.push(sql, ...answers[i]));
    fs.writeFileSync(file, `${out.join('\n')}\n`);
    console.log(`${file}: ${statements.length} statements`);
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
