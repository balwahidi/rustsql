// What `ALTER TABLE ... MODIFY` makes of the values of a column, on RustSQL and on MySQL.
//
//   node alterfuzz.cjs --port 34100 [--only FROM[:TO]] [--temp] [--mysql-base] [--jobs 4] [--all]
//
// Every type is converted to every other one. Each table holds one value, so that an error belongs
// to that value. Each conversion runs in strict and in non-strict mode, and compares the error
// number, the number of warnings and the stored value. MySQL converts temporary tables, which is
// much faster; for `NULL`, and everywhere with `--mysql-base`, it gets base tables. `--temp`
// converts temporary tables on RustSQL, which have their own code. `--only` takes parts of type names, `--all` prints every
// difference. Zero dates, which RustSQL does not support, are counted apart. About a minute.
'use strict';
const mysql = require('mysql2/promise');

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const at = args.indexOf(name);
  return at < 0 ? fallback : args[at + 1];
};
const port = +opt('--port', 34100);
const jobs = +opt('--jobs', 4);
const [onlyFrom, onlyTo] = (opt('--only', '') || '').split(':');
const rustsqlTemp = args.includes('--temp');
const mysqlTemp = !args.includes('--mysql-base');
const printAll = args.includes('--all');

const lit = (text) => `'${text.replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
const texts = [
  '', ' ', '0', '1', ' 12 ', '12abc', 'abc', '-1.5', '3.7e2', '1e400', '99999999999999999999',
  '2024', '99', '20240102', '2024-01-02', '2024-01-02 03:04:05.6789', '9999-12-31 23:59:59.9999999',
  '10:11:12', '-838:59:59', '900:00:00', '1 2:3:4', 'true', '{"a": 1}', '[1, 2]', '"q"', 'b',
  'a,b', '0x10', 'longer than five', 'été', 'ab   ',
].map(lit);
const moments = (...values) => values.map(lit);

// The source types with their values, as literals.
const SOURCES = [
  ['TINYINT', ['-128', '-1', '0', '1', '12', '99', '127']],
  ['TINYINT UNSIGNED', ['2', '255']],
  ['SMALLINT', ['-32768', '2024', '1901']],
  ['MEDIUMINT', ['8388607']],
  ['INT', ['-2147483648', '0', '5', '70', '2155', '101112', '20240102', '2147483647']],
  ['BIGINT', ['-9223372036854775808', '20240102030405', '240102', '9223372036854775807']],
  ['BIGINT UNSIGNED', ['18446744073709551615', '3']],
  ['INT(6) ZEROFILL', ['7', '20240102']],
  ['DECIMAL(10,0)', ['-1', '0', '101112', '20240102']],
  ['DECIMAL(20,6)', ['-1.500000', '0.000000', '0.400000', '101112.500000', '20240102030405.999999', '99999999999999.999999']],
  ['FLOAT', ['-0.5', '0', '1.5', '2024', '101112', '20240102', '3.4e38', '1.17e-38', '16777216']],
  ['DOUBLE', ['-1.5', '0', '0.1', '1e20', '1e300', '101112.7', '20240102030405.5', '123456.789012', '-8385959', '1e-7']],
  ['BIT(1)', ["b'0'", "b'1'"]],
  ['BIT(16)', ['0', '49', '12594', '65535']],
  ['BIT(64)', ['20240102', '18446744073709551615', '0x61626364']],
  ['YEAR', ['0', '1901', '2024', '2155']],
  ['DATE', moments('1000-01-01', '2024-01-02', '9999-12-31')],
  ['DATETIME', moments('2024-01-02 03:04:05', '9999-12-31 23:59:59', '1000-01-01 00:00:00')],
  ['DATETIME(6)', moments('2024-01-02 23:59:59.999999', '9999-12-31 23:59:59.500000', '1969-12-31 00:00:00.000001')],
  ['TIMESTAMP(3) NULL', moments('2024-06-30 23:59:59.999', '1970-01-01 00:00:01.000', '2038-01-19 03:14:07.499')],
  ['TIME', moments('00:00:00', '10:11:12', '-838:59:59', '101:02:03')],
  ['TIME(6)', moments('23:59:59.999999', '-00:00:00.500000', '00:20:24.000000')],
  ['CHAR(30)', texts],
  ['VARCHAR(30)', texts],
  ['TEXT', texts],
  ['VARCHAR(20) CHARACTER SET latin1', moments('été', '12', '2024-01-02', 'abc')],
  ['BINARY(8)', ["'12'", "'abc'", "x'00'", "x'ff'", "'10:11'"]],
  ['VARBINARY(30)', ["'12'", "'abc'", "' 7'", "x'00ff'", "x'c3a9'", "'2024-01-02'", "'1.5'", "''"]],
  ['BLOB', ["'12'", "'abc'", "x'ff00'", "'2024-01-02 03:04:05'", "'[1]'", "''"]],
  ["ENUM('b','a','1','2024-01-02','10:11:12','99')", moments('b', 'a', '1', '2024-01-02', '10:11:12', '99')],
  ["SET('b','a','1','2','2024')", moments('', 'a', 'b,a', '2', '1,2', '2024')],
  ['JSON', moments('1', '-1', '1.5', '1e2', '20240102', '18446744073709551615', 'true', 'null', '""', '"abc"', '"12"',
    '"2024-01-02"', '"2024-01-02 03:04:05.5"', '"10:11:12"', '[1]', '{"a": 1}')],
];

const TARGETS = [
  'TINYINT', 'TINYINT UNSIGNED', 'SMALLINT', 'MEDIUMINT', 'INT', 'INT UNSIGNED', 'BIGINT', 'BIGINT UNSIGNED',
  'DECIMAL(5,2)', 'DECIMAL(10,0)', 'DECIMAL(30,10)', 'DECIMAL(10,2) UNSIGNED', 'FLOAT', 'DOUBLE', 'FLOAT UNSIGNED',
  'BIT(1)', 'BIT(8)', 'BIT(64)', 'YEAR',
  'CHAR(2)', 'CHAR(40)', 'VARCHAR(5)', 'VARCHAR(64)', 'TINYTEXT', 'TEXT',
  'VARCHAR(64) CHARACTER SET latin1', 'VARCHAR(64) CHARACTER SET ascii',
  'BINARY(5)', 'VARBINARY(5)', 'VARBINARY(64)', 'TINYBLOB', 'BLOB',
  "ENUM('a','b','12','2024-01-02','1')", "SET('a','b','12','1','2')", 'JSON',
  'DATE', 'DATETIME', 'DATETIME(2)', 'TIMESTAMP NULL', 'TIME', 'TIME(3)',
  'INT NOT NULL', 'VARCHAR(64) NOT NULL', 'DATETIME NOT NULL', "ENUM('a','b') NOT NULL", 'BIT(8) NOT NULL',
];

const servers = {
  mysql: { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' },
  rustsql: { host: '127.0.0.1', port, user: 'app', password: 'auditpass' },
};

async function connect(name, database) {
  const c = await mysql.createConnection({
    ...servers[name],
    // The bytes that the server sends, so that no two forms of a value look alike.
    typeCast: (field) => field.buffer(),
    rowsAsArray: true,
  });
  await c.query(`DROP DATABASE IF EXISTS ${database}`);
  // MySQL's default collation on both, as RustSQL's own default is `utf8mb4_bin`.
  await c.query(`CREATE DATABASE ${database} COLLATE utf8mb4_0900_ai_ci`);
  await c.query(`USE ${database}`);
  await c.query("SET time_zone = '+00:00'");
  return c;
}

const shown = (buffer) => {
  if (buffer === null) return 'NULL';
  const text = buffer.toString('utf8');
  return /^[\x20-\x7e\u00a0-\u024f]*$/.test(text) ? `'${text}'` : `x'${buffer.toString('hex')}'`;
};

async function run(c, temp, from, value, to, strict) {
  const table = temp ? 'TEMPORARY TABLE' : 'TABLE';
  // A temporary table would hide a base table of the same name.
  const t = temp ? 'temp' : 'base';
  await c.query(`DROP ${table} IF EXISTS ${t}`);
  await c.query("SET sql_mode = ''");
  await c.query(`CREATE ${table} ${t} (x ${from})`);
  try {
    await c.query(`INSERT INTO ${t} VALUES (${value})`);
    const [stored] = await c.query(`SELECT x FROM ${t}`);
    const source = shown(stored[0][0]);
    await c.query(`SET sql_mode = '${strict ? 'STRICT_ALL_TABLES' : ''}'`);
    let outcome;
    try {
      const [ok] = await c.query(`ALTER TABLE ${t} MODIFY x ${to}`);
      const number = /^(ENUM|SET)/.test(to) ? ', x + 0' : '';
      const [rows] = await c.query(`SELECT x${number} FROM ${t}`);
      outcome = `ok, ${ok.warningStatus} warnings, ${rows.map((row) => row.map(shown).join(' #')).join()}`;
    } catch (error) {
      if (error.fatal) throw error;
      outcome = `error ${error.errno}`;
    }
    return { source, outcome };
  } catch (error) {
    if (error.fatal) throw error;
    return { source: `not inserted: ${error.errno}`, outcome: '' };
  }
}

(async () => {
  const started = Date.now();
  const cases = [];
  for (const [from, values] of SOURCES) {
    if (onlyFrom && !from.includes(onlyFrom)) continue;
    for (const to of TARGETS) {
      if (to === from || (onlyTo && !to.includes(onlyTo))) continue;
      for (const value of [...values, 'NULL']) {
        // A `NULL` differs from another one only next to `NOT NULL`.
        if (value === 'NULL' && !to.endsWith('NOT NULL') && !['INT', 'VARCHAR(64)', 'DATETIME', 'JSON'].includes(to)) continue;
        for (const strict of [true, false]) cases.push({ from, value, to, strict });
      }
    }
  }
  const results = new Array(cases.length);
  let next = 0;
  async function worker(id) {
    const database = `alterfuzz_${port}_${id}`;
    const m = await connect('mysql', database);
    const r = await connect('rustsql', database);
    while (next < cases.length) {
      const at = next++;
      const { from, value, to, strict } = cases[at];
      const [mysqlResult, rustsqlResult] = await Promise.all([
        // A temporary table of MySQL reports a `NULL` of an unchanged type another way.
        run(m, mysqlTemp && value !== 'NULL', from, value, to, strict),
        run(r, rustsqlTemp, from, value, to, strict),
      ]);
      results[at] = [mysqlResult, rustsqlResult];
    }
    for (const c of [m, r]) {
      await c.query(`DROP DATABASE ${database}`);
      await c.end();
    }
  }
  await Promise.all(Array.from({ length: jobs }, (_, id) => worker(id)));

  const groups = new Map();
  let zeroDates = 0;
  let inserts = 0;
  let differences = 0;
  cases.forEach(({ from, value, to, strict }, at) => {
    const [m, r] = results[at];
    if (m.source === r.source && m.outcome === r.outcome) return;
    if (m.source !== r.source) {
      // Not a matter of `ALTER TABLE`, but it must not go unnoticed.
      inserts++;
    } else if (/0000-00-00|'[0-9]{4}-00|-00[ ']/.test(m.outcome)) {
      zeroDates++;
      return;
    }
    differences++;
    const key = `${from} -> ${to}${strict ? '' : ' (not strict)'}`;
    const text = m.source !== r.source
      ? `${value}: stored before the change as ${m.source} by MySQL, ${r.source} by RustSQL`
      : `${value}: MySQL ${m.outcome} | RustSQL ${r.outcome}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(text);
  });
  for (const [key, texts] of groups) {
    console.log(`${key}: ${texts.length}`);
    for (const text of texts.slice(0, printAll ? texts.length : 2)) console.log(`    ${text}`);
  }
  console.log(
    `${cases.length} conversions, ${differences} differences (${inserts} of them before the change),` +
    ` ${zeroDates} more where MySQL stores a zero date, ${((Date.now() - started) / 1000).toFixed(0)} s`,
  );
  process.exit(differences ? 1 : 0);
})().catch((error) => {
  console.error(error);
  process.exit(2);
});
