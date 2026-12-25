// Differential probe of every MySQL 8.4 built-in function/operator: node functions.cjs <rustsql-port>
// Writes functions.csv and functions_detail.txt next to this file.
const fs = require('fs');
const path = require('path');
const mysql = require('mysql2/promise');
const port = +(process.argv[2] || 34140);
const compat = fs.readFileSync(path.join(__dirname, '../../COMPATIBILITY.md'), 'utf8');

// entries: [category, name, [queries]]. A query that does not start with SELECT/WITH is wrapped in "SELECT ".
const L = [];
const f = (cat, name, ...q) => L.push([cat, name, q]);
const T = 'FROM fx';

// comparison operators
for (const op of ['=', '<=>', '<>', '!=', '<', '<=', '>', '>=']) f('operator', op, `1 ${op} 2`, `'a' ${op} 'a'`, `NULL ${op} NULL`, `'' ${op} 0`, `'1abc' ${op} 1`, `18446744073709551615 ${op} -1`);
f('operator', 'BETWEEN', `2 BETWEEN 1 AND 3`, `NULL BETWEEN 1 AND 3`, `'b' NOT BETWEEN 'a' AND 'c'`, `'2024-01-02' BETWEEN '2024-01-01' AND '2024-01-03'`);
f('operator', 'IN', `1 IN (1,2)`, `1 NOT IN (2,NULL)`, `'a' IN ('A','b')`, `(1,2) IN ((1,2),(3,4))`);
f('operator', 'row comparison', `(1,2) = (1,2)`, `(1,2) < (1,3)`, `ROW(1,2) = ROW(1,2)`);
f('operator', 'IS NULL', `NULL IS NULL`, `'' IS NOT NULL`);
f('operator', 'IS TRUE/FALSE/UNKNOWN', `1 IS TRUE`, `0 IS FALSE`, `NULL IS UNKNOWN`, `NULL IS NOT TRUE`, `'abc' IS TRUE`);
f('operator', 'LIKE', `'abc' LIKE 'a%'`, `'abc' NOT LIKE '_b_'`, `NULL LIKE 'a'`, `'' LIKE ''`, `123 LIKE '1%'`, `'a%b' LIKE 'a!%b' ESCAPE '!'`, `'ABC' LIKE 'abc'`);
f('operator', 'REGEXP', `'abc' REGEXP '^a'`, `'abc' NOT REGEXP 'z'`, `NULL REGEXP 'a'`, `'abc' RLIKE 'b'`);
f('operator', 'SOUNDS LIKE', `'hello' SOUNDS LIKE 'hallo'`);
f('operator', 'AND', `1 AND 0`, `NULL AND 0`, `'1' AND 'abc'`);
f('operator', '&&', `1 && 1`, `NULL && 1`);
f('operator', 'OR', `1 OR 0`, `NULL OR 1`);
f('operator', '||', `1 || 0`, `'a' || 'b'`);
f('operator', 'XOR', `1 XOR 0`, `1 XOR 1`, `NULL XOR 1`);
f('operator', 'NOT', `NOT 1`, `NOT NULL`, `NOT 'abc'`);
f('operator', '!', `!1`, `!0`, `!NULL`);
f('operator', ':=', `@v := 5`, `@v := 'x'`);
f('operator', '+', `1 + 1`, `1.5 + 2.25`, `'3' + 4`, `'abc' + 1`, `NULL + 1`, `9223372036854775807 + 1`, `'2024-01-01' + 0`, `TRUE + TRUE`);
f('operator', '-', `5 - 7`, `1.50 - 0.5`, `-9223372036854775808 - 1`, `CAST(1 AS UNSIGNED) - 2`);
f('operator', 'unary -', `-(1+1)`, `- '5'`, `-NULL`, `- -5`);
f('operator', '*', `3 * 4`, `1.10 * 2.200`, `99999999999999999999 * 99999999999999999999`, `NULL * 1`);
f('operator', '/', `1 / 3`, `10 / 4`, `1.0000 / 3`, `1 / 0`, `'10' / '4'`, `7/2*2`);
f('operator', 'DIV', `7 DIV 2`, `-7 DIV 2`, `7 DIV 0`, `'7' DIV '2'`, `NULL DIV 1`, `7.9 DIV 2.1`);
f('operator', '%', `7 % 3`, `-7 % 3`, `7.5 % 2`, `7 % 0`);
f('operator', 'MOD (infix)', `7 MOD 3`, `NULL MOD 3`);
f('operator', '&', `5 & 3`, `NULL & 1`, `-1 & 255`, `'5' & 3`);
f('operator', '|', `5 | 2`, `NULL | 1`, `-1 | 0`);
f('operator', '^', `5 ^ 3`, `1 ^ NULL`);
f('operator', '~', `~5`, `~0`, `~NULL`);
f('operator', '<<', `1 << 4`, `1 << 64`, `NULL << 1`);
f('operator', '>>', `256 >> 4`, `1 >> NULL`);
f('operator', 'BINARY', `BINARY 'a' = 'A'`, `BINARY NULL`);
f('operator', 'COLLATE', `'a' COLLATE utf8mb4_0900_ai_ci = 'A'`, `'a' = 'A' COLLATE utf8mb4_bin`);
f('operator', '->', `j->'$.a' ${T} WHERE id=1`, `j->'$.zz' ${T} WHERE id=1`, `j->'$.b[0]' ${T} WHERE id=1`);
f('operator', '->>', `j->>'$.s' ${T} WHERE id=1`, `j->>'$.zz' ${T} WHERE id=1`);
f('operator', 'INTERVAL +/-', `'2024-01-31' + INTERVAL 1 MONTH`, `DATE '2024-03-31' - INTERVAL 1 MONTH`, `INTERVAL 1 DAY + '2024-01-01'`, `'2024-01-01 10:00:00' + INTERVAL '1:30' HOUR_MINUTE`, `'2024-01-01' + INTERVAL 1 QUARTER`, `'2024-01-01' + INTERVAL 1 WEEK`, `'2024-01-01' + INTERVAL '1-2' YEAR_MONTH`, `'2024-01-01' + INTERVAL '1 2:3:4' DAY_SECOND`, `'2024-01-01' + INTERVAL 5 MICROSECOND`, `NULL + INTERVAL 1 DAY`);
f('literal', 'DATE literal', `DATE '2024-01-02'`);
f('literal', 'TIME literal', `TIME '10:20:30'`);
f('literal', 'TIMESTAMP literal', `TIMESTAMP '2024-01-02 10:20:30'`);
f('literal', '_utf8mb4 introducer', `_utf8mb4'abc'`, `_binary'abc'`, `N'abc'`);
f('literal', 'adjacent string concat', `'a' 'b'`);
f('literal', 'double-quoted string', `"abc"`);
f('literal', 'scientific literal', `1e3`, `1.5E-3 * 2`);
f('literal', 'bit literal', `b'101' + 0`, `0b101 + 0`);
f('literal', 'hex literal', `0x41`, `X'4142'`, `0x10 + 0`);
f('literal', 'TRUE/FALSE', `TRUE`, `FALSE`);
f('literal', '\\ escapes', `'a\\nb'`, `'it''s'`, `'q\\'q'`, `'100\\%'`);

// control flow
f('control', 'CASE', `CASE 1 WHEN 1 THEN 'a' ELSE 'b' END`, `CASE WHEN NULL THEN 1 END`, `CASE WHEN 1 THEN 1 ELSE 2.5 END`, `CASE 'A' WHEN 'a' THEN 1 ELSE 0 END`);
f('control', 'IF', `IF(1,'a','b')`, `IF(NULL,1,2)`, `IF('abc',1,2)`, `IF(1, 1, 2.5)`);
f('control', 'IFNULL', `IFNULL(NULL,2)`, `IFNULL('',2)`, `IFNULL(NULL,NULL)`);
f('control', 'NULLIF', `NULLIF(1,1)`, `NULLIF(1,2)`, `NULLIF(NULL,1)`, `NULLIF('a','A')`);
f('comparison', 'COALESCE', `COALESCE(NULL,NULL,3)`, `COALESCE(NULL)`, `COALESCE('',1)`);
f('comparison', 'GREATEST', `GREATEST(1,5,3)`, `GREATEST(1,NULL)`, `GREATEST('a','B')`, `GREATEST(1,'10')`, `GREATEST(1,2.5)`);
f('comparison', 'LEAST', `LEAST(4,2,9)`, `LEAST(NULL,1)`, `LEAST('2024-01-01','2023-01-01')`);
f('comparison', 'INTERVAL()', `INTERVAL(23, 1, 15, 17, 30)`, `INTERVAL(NULL,1)`);
f('comparison', 'ISNULL', `ISNULL(NULL)`, `ISNULL(1)`, `ISNULL('')`);
f('comparison', 'STRCMP', `STRCMP('a','b')`, `STRCMP(NULL,'a')`, `STRCMP('a','A')`, `STRCMP(1,2)`);

// numeric
const num1 = (n, ...more) => f('numeric', n, `${n}(0.5)`, `${n}(NULL)`, `${n}(-1)`, `${n}('2abc')`, ...more);
num1('ABS', `ABS(-9223372036854775808)`, `ABS(-1.50)`);
for (const n of ['ACOS', 'ASIN', 'ATAN', 'COS', 'COT', 'DEGREES', 'EXP', 'LN', 'LOG10', 'LOG2', 'RADIANS', 'SIGN', 'SIN', 'SQRT', 'TAN']) num1(n);
f('numeric', 'ATAN2', `ATAN2(1,1)`, `ATAN2(NULL,1)`);
f('numeric', 'CEIL', `CEIL(1.2)`, `CEIL(-1.2)`, `CEIL(NULL)`, `CEIL('1.5')`, `CEIL(1.5e0)`);
f('numeric', 'CEILING', `CEILING(1.2)`);
f('numeric', 'FLOOR', `FLOOR(1.8)`, `FLOOR(-1.2)`, `FLOOR(NULL)`, `FLOOR('x')`);
f('numeric', 'CONV', `CONV('a',16,2)`, `CONV(-17,10,-18)`, `CONV(NULL,10,2)`, `CONV('',10,2)`);
f('numeric', 'CRC32', `CRC32('MySQL')`, `CRC32('')`, `CRC32(NULL)`);
f('numeric', 'LOG', `LOG(2)`, `LOG(10,100)`, `LOG(0)`);
f('numeric', 'MOD', `MOD(10,3)`, `MOD(10,0)`, `MOD(NULL,1)`, `MOD(10.5,3)`);
f('numeric', 'PI', `PI()`);
f('numeric', 'POW', `POW(2,10)`, `POW(2,-1)`, `POW(NULL,2)`);
f('numeric', 'POWER', `POWER(2,3)`);
f('numeric', 'RAND', `RAND() >= 0`, `RAND(5)`, `id ${T} ORDER BY RAND() LIMIT 0`);
f('numeric', 'ROUND', `ROUND(2.5)`, `ROUND(-2.5)`, `ROUND(2.5e0)`, `ROUND(1234.5678,2)`, `ROUND(1234,-2)`, `ROUND(NULL,1)`, `ROUND('2.567',1)`, `ROUND(1.2, 40)`);
f('numeric', 'TRUNCATE', `TRUNCATE(1.999,1)`, `TRUNCATE(-1.999,1)`, `TRUNCATE(122,-2)`, `TRUNCATE(NULL,1)`);

// date and time
const D = `'2024-03-15 13:45:30.123456'`;
f('datetime', 'ADDDATE', `ADDDATE('2024-01-01', 31)`, `ADDDATE('2024-01-01', INTERVAL 1 MONTH)`, `ADDDATE(NULL,1)`);
f('datetime', 'ADDTIME', `ADDTIME('10:00:00','01:30:00')`, `ADDTIME(NULL,'1')`, `ADDTIME(${D},'1 1:1:1')`);
f('datetime', 'CONVERT_TZ', `CONVERT_TZ('2024-01-01 12:00:00','+00:00','+10:00')`, `CONVERT_TZ(NULL,'+00:00','+01:00')`);
f('datetime', 'CURDATE', `CURDATE() > '2000-01-01'`, `LENGTH(CURDATE())`);
f('datetime', 'CURRENT_DATE', `LENGTH(CURRENT_DATE)`, `LENGTH(CURRENT_DATE())`);
f('datetime', 'CURRENT_TIME', `LENGTH(CURRENT_TIME)`, `LENGTH(CURRENT_TIME())`, `LENGTH(CURRENT_TIME(3))`);
f('datetime', 'CURTIME', `LENGTH(CURTIME())`, `LENGTH(CURTIME(6))`);
f('datetime', 'CURRENT_TIMESTAMP', `LENGTH(CURRENT_TIMESTAMP)`, `LENGTH(CURRENT_TIMESTAMP(3))`);
f('datetime', 'NOW', `LENGTH(NOW())`, `LENGTH(NOW(6))`, `NOW() > '2000-01-01'`, `YEAR(NOW())`, `NOW() - INTERVAL 1 DAY < NOW()`);
f('datetime', 'LOCALTIME', `LENGTH(LOCALTIME)`, `LENGTH(LOCALTIME())`);
f('datetime', 'LOCALTIMESTAMP', `LENGTH(LOCALTIMESTAMP)`, `LENGTH(LOCALTIMESTAMP(3))`);
f('datetime', 'SYSDATE', `LENGTH(SYSDATE())`);
f('datetime', 'UTC_DATE', `LENGTH(UTC_DATE())`, `LENGTH(UTC_DATE)`);
f('datetime', 'UTC_TIME', `LENGTH(UTC_TIME())`);
f('datetime', 'UTC_TIMESTAMP', `LENGTH(UTC_TIMESTAMP())`, `LENGTH(UTC_TIMESTAMP(6))`);
f('datetime', 'DATE', `DATE(${D})`, `DATE(NULL)`, `DATE('')`, `DATE('abc')`, `DATE(20240101)`, `DATE(dt) ${T} WHERE id=1`);
f('datetime', 'DATE_ADD', `DATE_ADD('2024-01-31', INTERVAL 1 MONTH)`, `DATE_ADD(NULL, INTERVAL 1 DAY)`, `DATE_ADD('abc', INTERVAL 1 DAY)`, `DATE_ADD(dt, INTERVAL 90 MINUTE) ${T} WHERE id=1`, `DATE_ADD('9999-12-31', INTERVAL 1 DAY)`);
f('datetime', 'DATE_SUB', `DATE_SUB('2024-03-31', INTERVAL 1 MONTH)`, `DATE_SUB(NOW(), INTERVAL 1 DAY) < NOW()`);
f('datetime', 'DATE_FORMAT', `DATE_FORMAT(${D}, '%Y-%m-%d %H:%i:%s')`, `DATE_FORMAT(NULL,'%Y')`, `DATE_FORMAT(${D},'')`, `DATE_FORMAT('abc','%Y')`, `DATE_FORMAT(dt,'%W %M %e') ${T} WHERE id=1`);
f('datetime', 'DATEDIFF', `DATEDIFF('2024-03-01','2024-02-01')`, `DATEDIFF(NULL,'2024-01-01')`, `DATEDIFF('abc','2024-01-01')`, `DATEDIFF(${D},'2024-03-15')`);
f('datetime', 'DAY', `DAY('2024-03-15')`, `DAY(NULL)`, `DAY('abc')`);
f('datetime', 'DAYNAME', `DAYNAME('2024-03-15')`, `DAYNAME(NULL)`);
f('datetime', 'DAYOFMONTH', `DAYOFMONTH('2024-03-15')`);
f('datetime', 'DAYOFWEEK', `DAYOFWEEK('2024-03-15')`);
f('datetime', 'DAYOFYEAR', `DAYOFYEAR('2024-03-15')`);
f('datetime', 'EXTRACT', `EXTRACT(YEAR FROM ${D})`, `EXTRACT(MONTH FROM ${D})`, `EXTRACT(YEAR_MONTH FROM ${D})`, `EXTRACT(DAY_MICROSECOND FROM ${D})`, `EXTRACT(WEEK FROM ${D})`, `EXTRACT(QUARTER FROM NULL)`);
f('datetime', 'FROM_DAYS', `FROM_DAYS(738000)`, `FROM_DAYS(0)`);
f('datetime', 'FROM_UNIXTIME', `FROM_UNIXTIME(0)`, `FROM_UNIXTIME(1700000000)`, `FROM_UNIXTIME(1700000000,'%Y')`, `FROM_UNIXTIME(NULL)`);
f('datetime', 'GET_FORMAT', `GET_FORMAT(DATE,'USA')`);
f('datetime', 'HOUR', `HOUR('13:45:30')`, `HOUR(${D})`, `HOUR(NULL)`, `HOUR('838:59:59')`);
f('datetime', 'MINUTE', `MINUTE(${D})`, `MINUTE(NULL)`);
f('datetime', 'SECOND', `SECOND(${D})`);
f('datetime', 'MICROSECOND', `MICROSECOND(${D})`, `MICROSECOND(NULL)`);
f('datetime', 'LAST_DAY', `LAST_DAY('2024-02-10')`, `LAST_DAY(NULL)`, `LAST_DAY('abc')`);
f('datetime', 'MAKEDATE', `MAKEDATE(2024,60)`, `MAKEDATE(2024,0)`);
f('datetime', 'MAKETIME', `MAKETIME(12,15,30)`, `MAKETIME(12,61,0)`);
f('datetime', 'MONTH', `MONTH('2024-03-15')`, `MONTH(NULL)`, `MONTH('')`);
f('datetime', 'MONTHNAME', `MONTHNAME('2024-03-15')`);
f('datetime', 'YEAR', `YEAR('2024-03-15')`, `YEAR(NULL)`, `YEAR('abc')`, `YEAR(20240101)`);
f('datetime', 'PERIOD_ADD', `PERIOD_ADD(202401,2)`);
f('datetime', 'PERIOD_DIFF', `PERIOD_DIFF(202403,202401)`);
f('datetime', 'QUARTER', `QUARTER('2024-05-01')`);
f('datetime', 'SEC_TO_TIME', `SEC_TO_TIME(3661)`, `SEC_TO_TIME(NULL)`, `SEC_TO_TIME(99999999)`, `SEC_TO_TIME(-5)`);
f('datetime', 'STR_TO_DATE', `STR_TO_DATE('15/03/2024','%d/%m/%Y')`, `STR_TO_DATE('abc','%Y')`, `STR_TO_DATE(NULL,'%Y')`);
f('datetime', 'SUBDATE', `SUBDATE('2024-01-10', 5)`, `SUBDATE('2024-01-10', INTERVAL 1 DAY)`);
f('datetime', 'SUBTIME', `SUBTIME('10:00:00','01:30:00')`, `SUBTIME(NULL,'1')`);
f('datetime', 'TIME', `TIME(${D})`, `TIME(NULL)`, `TIME('abc')`);
f('datetime', 'TIME_FORMAT', `TIME_FORMAT('13:45:30','%H %k %h %i %s %p')`);
f('datetime', 'TIME_TO_SEC', `TIME_TO_SEC('01:01:01')`, `TIME_TO_SEC(NULL)`);
f('datetime', 'TIMEDIFF', `TIMEDIFF('12:00:00','10:30:00')`, `TIMEDIFF('2024-01-02 00:00:00','2024-01-01 00:00:00')`, `TIMEDIFF(NULL,'1')`);
f('datetime', 'TIMESTAMP', `TIMESTAMP('2024-01-01')`, `TIMESTAMP('2024-01-01','12:00:00')`);
f('datetime', 'TIMESTAMPADD', `TIMESTAMPADD(MINUTE,1,'2024-01-02')`, `TIMESTAMPADD(MONTH,1,'2024-01-31')`);
f('datetime', 'TIMESTAMPDIFF', `TIMESTAMPDIFF(MONTH,'2024-01-01','2024-03-15')`, `TIMESTAMPDIFF(YEAR,'2000-02-29','2024-02-28')`, `TIMESTAMPDIFF(SECOND,NULL,'2024-01-01')`);
f('datetime', 'TO_DAYS', `TO_DAYS('2024-01-01')`, `TO_DAYS(NULL)`);
f('datetime', 'TO_SECONDS', `TO_SECONDS('2024-01-01')`);
f('datetime', 'UNIX_TIMESTAMP', `UNIX_TIMESTAMP('2024-01-01 00:00:00')`, `UNIX_TIMESTAMP() > 0`, `UNIX_TIMESTAMP(NULL)`, `UNIX_TIMESTAMP(dt) ${T} WHERE id=1`);
f('datetime', 'WEEK', `WEEK('2024-01-01')`, `WEEK('2024-01-01',3)`);
f('datetime', 'WEEKDAY', `WEEKDAY('2024-03-15')`);
f('datetime', 'WEEKOFYEAR', `WEEKOFYEAR('2024-03-15')`);
f('datetime', 'YEARWEEK', `YEARWEEK('2024-01-01')`);

// string
f('string', 'ASCII', `ASCII('a')`, `ASCII('')`, `ASCII(NULL)`, `ASCII(2)`);
f('string', 'BIN', `BIN(12)`, `BIN(NULL)`, `BIN(-1)`);
f('string', 'BIT_LENGTH', `BIT_LENGTH('text')`, `BIT_LENGTH(NULL)`, `BIT_LENGTH('')`, `BIT_LENGTH('é')`);
f('string', 'CHAR', `CHAR(77,121)`, `CHAR(NULL)`, `CHAR(65 USING utf8mb4)`);
f('string', 'CHAR_LENGTH', `CHAR_LENGTH('héllo😀')`, `CHAR_LENGTH('')`, `CHAR_LENGTH(NULL)`, `CHAR_LENGTH(12345)`, `CHAR_LENGTH('a  ')`);
f('string', 'CHARACTER_LENGTH', `CHARACTER_LENGTH('abc')`);
f('string', 'CONCAT', `CONCAT('a','b')`, `CONCAT('a',NULL)`, `CONCAT('')`, `CONCAT(1,2.50)`, `CONCAT('d:', d) ${T} WHERE id=1`, `CONCAT(dt,'') ${T} WHERE id=1`, `CONCAT(f,'') ${T} WHERE id=1`, `CONCAT(1e20)`, `CONCAT(0.1e0+0.2e0)`, `CONCAT(TRUE)`);
f('string', 'CONCAT_WS', `CONCAT_WS(',','a',NULL,'b')`, `CONCAT_WS(NULL,'a')`, `CONCAT_WS(',','')`);
f('string', 'ELT', `ELT(2,'a','b')`, `ELT(0,'a')`, `ELT(NULL,'a')`);
f('string', 'EXPORT_SET', `EXPORT_SET(5,'Y','N',',',4)`);
f('string', 'FIELD', `FIELD('b','a','b')`, `FIELD('z','a')`, `FIELD(NULL,'a')`, `FIELD(2,1,2,3)`, `FIELD('B','a','b')`);
f('string', 'FIND_IN_SET', `FIND_IN_SET('b','a,b,c')`, `FIND_IN_SET('d','a,b')`, `FIND_IN_SET(NULL,'a')`, `FIND_IN_SET('a','')`);
f('string', 'FORMAT', `FORMAT(1234567.891,2)`, `FORMAT(NULL,2)`, `FORMAT(1,0,'de_DE')`);
f('string', 'FROM_BASE64', `FROM_BASE64('YWJj')`, `FROM_BASE64(NULL)`);
f('string', 'TO_BASE64', `TO_BASE64('abc')`, `TO_BASE64('')`);
f('string', 'HEX', `HEX('abc')`, `HEX(255)`, `HEX(NULL)`, `HEX('')`, `HEX(-1)`, `HEX(1.5)`);
f('string', 'UNHEX', `UNHEX('4D7953514C')`, `UNHEX('zz')`, `UNHEX(NULL)`, `UNHEX('')`, `UNHEX('F')`);
f('string', 'INSERT()', `INSERT('Quadratic', 3, 4, 'What')`, `INSERT(NULL,1,1,'a')`);
f('string', 'INSTR', `INSTR('foobarbar','bar')`, `INSTR(NULL,'a')`, `INSTR('abc','')`, `INSTR('ABC','b')`);
f('string', 'LCASE', `LCASE('ABC')`);
f('string', 'LOWER', `LOWER('ÀBÇ')`, `LOWER(NULL)`, `LOWER('')`, `LOWER(123)`);
f('string', 'UCASE', `UCASE('abc')`);
f('string', 'UPPER', `UPPER('àbçß')`, `UPPER(NULL)`);
f('string', 'LEFT', `LEFT('foobar',5)`, `LEFT('abc',-1)`, `LEFT('abc',NULL)`, `LEFT('abc',100)`, `LEFT(12345,2)`, `LEFT('abc','2')`);
f('string', 'RIGHT', `RIGHT('foobar',4)`, `RIGHT('abc',0)`);
f('string', 'LENGTH', `LENGTH('é😀')`, `LENGTH(NULL)`, `LENGTH('')`);
f('string', 'OCTET_LENGTH', `OCTET_LENGTH('abc')`);
f('string', 'LOAD_FILE', `LOAD_FILE('/nonexistent')`);
f('string', 'LOCATE', `LOCATE('bar','foobarbar')`, `LOCATE('bar','foobarbar',5)`, `LOCATE('a','abc',0)`, `LOCATE(NULL,'a')`);
f('string', 'POSITION', `POSITION('b' IN 'abc')`);
f('string', 'LPAD', `LPAD('hi',5,'?')`, `LPAD('hi',1,'?')`, `LPAD('hi',-1,'?')`, `LPAD('hi',5,'')`, `LPAD(NULL,1,'a')`, `LPAD(7,3,'0')`);
f('string', 'RPAD', `RPAD('hi',5,'?')`, `RPAD('hi',0,'?')`);
f('string', 'LTRIM', `LTRIM('  a ')`, `LTRIM(NULL)`, `HEX(LTRIM('\\ta'))`);
f('string', 'RTRIM', `CONCAT('[',RTRIM(' a  '),']')`);
f('string', 'TRIM', `CONCAT('[',TRIM('  a  '),']')`, `TRIM(NULL)`, `TRIM(LEADING 'x' FROM 'xxxbarxxx')`, `TRIM(TRAILING 'xyz' FROM 'barxxyz')`, `TRIM(BOTH 'x' FROM 'xxxbarxxx')`, `TRIM('x' FROM 'xbarx')`);
f('string', 'MAKE_SET', `MAKE_SET(1|4,'a','b','c')`);
f('string', 'MID', `MID('abcdef',2,3)`);
f('string', 'OCT', `OCT(12)`, `OCT(NULL)`);
f('string', 'ORD', `ORD('2')`, `ORD('é')`);
f('string', 'QUOTE', `QUOTE('Don\\'t!')`, `QUOTE(NULL)`);
f('string', 'REPEAT', `REPEAT('My',3)`, `REPEAT('a',0)`, `REPEAT('a',-1)`, `REPEAT(NULL,1)`);
f('string', 'REPLACE', `REPLACE('www.a.com','w','Ww')`, `REPLACE(NULL,'a','b')`, `REPLACE('abc','','x')`, `REPLACE('AaA','a','b')`);
f('string', 'REVERSE', `REVERSE('ab😀')`, `REVERSE(NULL)`, `REVERSE('')`);
f('string', 'SOUNDEX', `SOUNDEX('Hello')`);
f('string', 'SPACE', `LENGTH(SPACE(6))`, `SPACE(-1)`);
f('string', 'SUBSTR', `SUBSTR('abcdef',2)`, `SUBSTR('abc',0)`, `SUBSTR('abcdef',-3,2)`, `SUBSTR(NULL,1)`, `SUBSTR('abc' FROM 2 FOR 1)`);
f('string', 'SUBSTRING', `SUBSTRING('héllo😀',2,3)`, `SUBSTRING('abc',1,-1)`, `SUBSTRING('abc' FROM -2)`, `SUBSTRING(12345,2,2)`);
f('string', 'SUBSTRING_INDEX', `SUBSTRING_INDEX('a.b.c','.',2)`, `SUBSTRING_INDEX('a.b.c','.',-1)`, `SUBSTRING_INDEX(NULL,'.',1)`, `SUBSTRING_INDEX('abc','',1)`);
f('string', 'WEIGHT_STRING', `HEX(WEIGHT_STRING('ab'))`);
f('string', 'REGEXP_INSTR', `REGEXP_INSTR('dog cat dog', 'dog', 2)`);
f('string', 'REGEXP_LIKE', `REGEXP_LIKE('abc','ABC')`, `REGEXP_LIKE('abc','ABC','c')`, `REGEXP_LIKE(NULL,'a')`, `REGEXP_LIKE('a','[')`, `REGEXP_LIKE('a1','^[[:alpha:]]\\\\d$')`, `REGEXP_LIKE('foo bar','\\\\bbar\\\\b')`);
f('string', 'REGEXP_REPLACE', `REGEXP_REPLACE('a b c', 'b', 'X')`, `REGEXP_REPLACE('abc123', '[0-9]+', '')`);
f('string', 'REGEXP_SUBSTR', `REGEXP_SUBSTR('abc def', '[a-z]+', 1, 2)`);

// cast
for (const [t, v] of [['CHAR', '123'], ['CHAR(2)', "'abc'"], ['SIGNED', "'12abc'"], ['UNSIGNED', '-1'], ['UNSIGNED INTEGER', "'5'"], ['SIGNED INTEGER', '3.7'], ['DECIMAL(10,2)', "'3.14159'"], ['DECIMAL', '2.5'], ['DOUBLE', "'1.5'"], ['FLOAT', '1.5'], ['REAL', '2'], ['DATE', "'2024-03-15 10:00:00'"], ['DATETIME', "'2024-03-15'"], ['DATETIME(3)', "'2024-03-15 10:00:00.1239'"], ['TIME', "'10:20:30'"], ['TIME(2)', "'10:20:30.456'"], ['YEAR', "'2024'"], ['BINARY', "'ab'"], ['BINARY(4)', "'ab'"], ['JSON', "'{\"a\":1}'"], ['NCHAR', "'a'"], ['CHAR CHARACTER SET utf8mb4', "'a'"]]) f('cast', `CAST AS ${t}`, `CAST(${v} AS ${t})`, `CAST(NULL AS ${t})`, `CAST('' AS ${t})`);
f('cast', 'CAST AS ... ARRAY / multi-valued', `CAST('[1,2]' AS UNSIGNED ARRAY)`);
f('cast', 'CONVERT(expr,type)', `CONVERT('5', SIGNED)`, `CONVERT(12, CHAR)`, `CONVERT('2024-01-01', DATE)`);
f('cast', 'CONVERT(... USING)', `CONVERT('abc' USING utf8mb4)`, `CONVERT('abc' USING binary)`, `CONVERT('abc' USING latin1)`);
f('cast', 'implicit str->num', `'10' = 10.0`, `'1e2' + 0`, `'  12  ' + 0`, `'0x10' + 0`, `'abc' = 0`, `1 = '1abc'`);
f('cast', 'implicit date', `DATE '2024-01-01' = '2024-1-1'`, `'2024-01-01' < dt ${T} WHERE id=1`, `da = 20240315 ${T} WHERE id=1`);

// XML
f('xml', 'ExtractValue', `ExtractValue('<a><b>x</b></a>','/a/b')`);
f('xml', 'UpdateXML', `UpdateXML('<a><b>x</b></a>','/a/b','<c/>')`);

// bit
f('bit', 'BIT_COUNT', `BIT_COUNT(29)`, `BIT_COUNT(NULL)`, `BIT_COUNT(-1)`);

// encryption / compression
f('encryption', 'MD5', `MD5('testing')`, `MD5('')`, `MD5(NULL)`);
f('encryption', 'SHA1', `SHA1('abc')`, `SHA1(NULL)`);
f('encryption', 'SHA', `SHA('abc')`);
f('encryption', 'SHA2', `SHA2('abc',256)`, `SHA2('abc',512)`, `SHA2(NULL,256)`, `SHA2('abc',100)`);
f('encryption', 'AES_ENCRYPT', `HEX(AES_ENCRYPT('text','key'))`);
f('encryption', 'AES_DECRYPT', `AES_DECRYPT(UNHEX('00'),'key')`);
f('encryption', 'COMPRESS', `LENGTH(COMPRESS(REPEAT('a',100)))`, `LENGTH(COMPRESS(''))`);
f('encryption', 'UNCOMPRESS', `UNCOMPRESS(COMPRESS('abc'))`);
f('encryption', 'UNCOMPRESSED_LENGTH', `UNCOMPRESSED_LENGTH(COMPRESS('abc'))`);
f('encryption', 'RANDOM_BYTES', `LENGTH(RANDOM_BYTES(16))`);
f('encryption', 'STATEMENT_DIGEST', `LENGTH(STATEMENT_DIGEST('select 1'))`);
f('encryption', 'STATEMENT_DIGEST_TEXT', `STATEMENT_DIGEST_TEXT('select 1')`);
f('encryption', 'VALIDATE_PASSWORD_STRENGTH', `VALIDATE_PASSWORD_STRENGTH('abc')`);

// locking
f('locking', 'GET_LOCK', `GET_LOCK('surface_l',0)`);
f('locking', 'RELEASE_LOCK', `RELEASE_LOCK('surface_l')`);
f('locking', 'IS_FREE_LOCK', `IS_FREE_LOCK('surface_x')`);
f('locking', 'IS_USED_LOCK', `IS_USED_LOCK('surface_x')`);
f('locking', 'RELEASE_ALL_LOCKS', `RELEASE_ALL_LOCKS()`);

// information
f('info', 'BENCHMARK', `BENCHMARK(10,1)`);
f('info', 'CHARSET', `CHARSET('a')`, `CHARSET(1)`);
f('info', 'COERCIBILITY', `COERCIBILITY('a')`);
f('info', 'COLLATION', `COLLATION('a')`, `COLLATION(s) ${T} WHERE id=1`);
f('info', 'CONNECTION_ID', `CONNECTION_ID() > 0`);
f('info', 'CURRENT_ROLE', `CURRENT_ROLE()`);
f('info', 'CURRENT_USER', `CURRENT_USER() IS NOT NULL`, `CURRENT_USER IS NOT NULL`);
f('info', 'DATABASE', `DATABASE()`);
f('info', 'SCHEMA', `SCHEMA()`);
f('info', 'FOUND_ROWS', `FOUND_ROWS() >= 0`, `SQL_CALC_FOUND_ROWS id ${T} LIMIT 1`);
f('info', 'ICU_VERSION', `ICU_VERSION() IS NOT NULL`);
f('info', 'LAST_INSERT_ID', `LAST_INSERT_ID()`, `LAST_INSERT_ID(7)`);
f('info', 'ROLES_GRAPHML', `ROLES_GRAPHML() IS NOT NULL`);
f('info', 'ROW_COUNT', `ROW_COUNT()`);
f('info', 'SESSION_USER', `SESSION_USER() IS NOT NULL`);
f('info', 'SYSTEM_USER', `SYSTEM_USER() IS NOT NULL`);
f('info', 'USER', `USER() IS NOT NULL`, `LEFT(USER(), 1) <> ''`);
f('info', 'VERSION', `LEFT(VERSION(),5)`);

// JSON
const J = `'{"a":1,"b":[1,2,3],"s":"x"}'`;
f('json', 'JSON_ARRAY', `JSON_ARRAY(1,'a',NULL,TRUE,2.50)`, `JSON_ARRAY()`, `JSON_ARRAY(d, dt, da) ${T} WHERE id=1`);
f('json', 'JSON_OBJECT', `JSON_OBJECT('k',1,'b',NULL)`, `JSON_OBJECT()`, `JSON_OBJECT(NULL,1)`, `JSON_OBJECT('id',id,'d',d,'dt',dt,'j',j) ${T} WHERE id=1`);
f('json', 'JSON_QUOTE', `JSON_QUOTE('null')`, `JSON_QUOTE(NULL)`);
f('json', 'JSON_CONTAINS', `JSON_CONTAINS(${J},'1','$.a')`, `JSON_CONTAINS(${J},'[1,3]','$.b')`, `JSON_CONTAINS(NULL,'1')`, `JSON_CONTAINS('abc','1')`);
f('json', 'JSON_CONTAINS_PATH', `JSON_CONTAINS_PATH(${J},'one','$.a','$.z')`, `JSON_CONTAINS_PATH(${J},'all','$.a','$.z')`);
f('json', 'JSON_EXTRACT', `JSON_EXTRACT(${J},'$.b[1]')`, `JSON_EXTRACT(${J},'$.*')`, `JSON_EXTRACT(${J},'$.b[*]')`, `JSON_EXTRACT(${J},'$**.a')`, `JSON_EXTRACT(${J},'$.b[last]')`, `JSON_EXTRACT(${J},'$.b[0 to 1]')`, `JSON_EXTRACT(${J},'$.z')`, `JSON_EXTRACT(NULL,'$')`, `JSON_EXTRACT('{bad','$')`, `JSON_EXTRACT(${J},'bad')`);
f('json', 'JSON_KEYS', `JSON_KEYS(${J})`, `JSON_KEYS('[1]')`);
f('json', 'JSON_OVERLAPS', `JSON_OVERLAPS('[1,2]','[2,3]')`);
f('json', 'JSON_SEARCH', `JSON_SEARCH(${J},'one','x')`);
f('json', 'JSON_VALUE', `JSON_VALUE(${J},'$.a')`, `JSON_VALUE(${J},'$.a' RETURNING UNSIGNED)`);
f('json', 'MEMBER OF', `2 MEMBER OF('[1,2]')`);
f('json', 'JSON_ARRAY_APPEND', `JSON_ARRAY_APPEND('[1]','$',2)`);
f('json', 'JSON_ARRAY_INSERT', `JSON_ARRAY_INSERT('[1,3]','$[1]',2)`);
f('json', 'JSON_INSERT', `JSON_INSERT(${J},'$.a',9,'$.c',2)`, `JSON_INSERT(NULL,'$.a',1)`);
f('json', 'JSON_MERGE', `JSON_MERGE('[1]','[2]')`);
f('json', 'JSON_MERGE_PATCH', `JSON_MERGE_PATCH('{"a":1}','{"a":null,"b":2}')`);
f('json', 'JSON_MERGE_PRESERVE', `JSON_MERGE_PRESERVE('{"a":1}','{"a":2}')`);
f('json', 'JSON_REMOVE', `JSON_REMOVE(${J},'$.a')`, `JSON_REMOVE(${J},'$')`);
f('json', 'JSON_REPLACE', `JSON_REPLACE(${J},'$.a',9,'$.c',2)`, `JSON_REPLACE(${J},'$.a',CAST('[1]' AS JSON))`);
f('json', 'JSON_SET', `JSON_SET(${J},'$.a',9,'$.c',2)`, `JSON_SET(${J},'$.a',NULL)`, `JSON_SET(${J},'$.b[10]',9)`, `JSON_SET(j,'$.n',d) ${T} WHERE id=1`);
f('json', 'JSON_UNQUOTE', `JSON_UNQUOTE('"a\\\\nb"')`, `JSON_UNQUOTE('abc')`, `JSON_UNQUOTE(NULL)`);
f('json', 'JSON_DEPTH', `JSON_DEPTH('[1,[2]]')`);
f('json', 'JSON_LENGTH', `JSON_LENGTH(${J})`, `JSON_LENGTH(${J},'$.b')`, `JSON_LENGTH(NULL)`, `JSON_LENGTH('1')`);
f('json', 'JSON_TYPE', `JSON_TYPE('1')`, `JSON_TYPE('1.5')`, `JSON_TYPE('true')`, `JSON_TYPE('"s"')`, `JSON_TYPE('null')`, `JSON_TYPE(NULL)`, `JSON_TYPE(JSON_ARRAY(dt)) ${T} WHERE id=1`, `JSON_TYPE('18446744073709551615')`, `JSON_TYPE(CAST(d AS JSON)) ${T} WHERE id=1`);
f('json', 'JSON_VALID', `JSON_VALID('{}')`, `JSON_VALID('x')`, `JSON_VALID(NULL)`, `JSON_VALID(1)`);
f('json', 'JSON_TABLE', `SELECT * FROM JSON_TABLE('[{"a":1},{"a":2}]', '$[*]' COLUMNS (a INT PATH '$.a')) AS jt`);
f('json', 'JSON_SCHEMA_VALID', `JSON_SCHEMA_VALID('{"type":"object"}','{}')`);
f('json', 'JSON_SCHEMA_VALIDATION_REPORT', `JSON_SCHEMA_VALIDATION_REPORT('{"type":"object"}','{}')`);
f('json', 'JSON_PRETTY', `JSON_PRETTY('[1,2]')`);
f('json', 'JSON_STORAGE_FREE', `JSON_STORAGE_FREE('[1]')`);
f('json', 'JSON_STORAGE_SIZE', `JSON_STORAGE_SIZE('[1]')`);

// spatial (declared unsupported types)
for (const [n, q] of [['ST_GeomFromText', `ST_AsText(ST_GeomFromText('POINT(1 1)'))`], ['ST_Distance_Sphere', `ST_Distance_Sphere(POINT(0,0),POINT(1,1))`], ['POINT', `ST_X(POINT(1,2))`]]) f('spatial', n, q);

// aggregate
const agg = (n, ...q) => f('aggregate', n, ...q);
for (const n of ['AVG', 'COUNT', 'MAX', 'MIN', 'SUM', 'BIT_AND', 'BIT_OR', 'BIT_XOR', 'STD', 'STDDEV', 'STDDEV_POP', 'STDDEV_SAMP', 'VAR_POP', 'VAR_SAMP', 'VARIANCE']) agg(n, `${n}(i) ${T}`, `${n}(d) ${T}`, `${n}(i) ${T} WHERE 1=0`, `${n}(NULL) ${T}`, `${n}(s) ${T}`, `${n}(f) ${T}`);
agg('COUNT DISTINCT', `COUNT(DISTINCT g) ${T}`, `COUNT(DISTINCT g, i) ${T}`);
agg('MIN/MAX of date/string', `MIN(dt) ${T}`, `MAX(da) ${T}`, `MIN(s) ${T}`, `MAX(j) ${T}`);
agg('GROUP_CONCAT', `GROUP_CONCAT(s ORDER BY id) ${T}`, `GROUP_CONCAT(DISTINCT g ORDER BY g DESC SEPARATOR '|') ${T}`, `GROUP_CONCAT(g, ':', i ORDER BY id) ${T}`, `GROUP_CONCAT(s) ${T} WHERE 1=0`, `GROUP_CONCAT(d ORDER BY d) ${T}`);
agg('JSON_ARRAYAGG', `JSON_ARRAYAGG(i) ${T}`, `JSON_ARRAYAGG(i) ${T} WHERE 1=0`);
agg('JSON_OBJECTAGG', `JSON_OBJECTAGG(id, s) ${T}`);
agg('ANY_VALUE', `g, ANY_VALUE(i) ${T} GROUP BY g ORDER BY g`);
agg('WITH ROLLUP', `g, SUM(i) ${T} GROUP BY g WITH ROLLUP`);
agg('GROUPING()', `GROUPING(g), SUM(i) ${T} GROUP BY g WITH ROLLUP`);
agg('aggregate FILTER in expr', `SUM(i)+COUNT(*) ${T}`, `ROUND(AVG(d),1) ${T}`, `SUM(i > 1) ${T}`, `COUNT(CASE WHEN i>1 THEN 1 END) ${T}`, `IFNULL(SUM(i),0) ${T} WHERE 1=0`);
agg('GROUP BY alias/position', `g AS x, COUNT(*) ${T} GROUP BY x ORDER BY x`, `g, COUNT(*) ${T} GROUP BY 1 ORDER BY 2 DESC, 1`);
agg('HAVING without GROUP BY', `id ${T} HAVING id > 1 ORDER BY id`);
agg('non-aggregated column (ONLY_FULL_GROUP_BY off)', `g, i, COUNT(*) ${T} GROUP BY g ORDER BY g`);

// window
const W = (n, ...q) => f('window', n, ...q);
W('ROW_NUMBER', `ROW_NUMBER() OVER (ORDER BY id) ${T}`);
W('RANK', `RANK() OVER (ORDER BY g) ${T} ORDER BY 1`);
W('DENSE_RANK', `DENSE_RANK() OVER (ORDER BY g) ${T} ORDER BY 1`);
W('PERCENT_RANK', `PERCENT_RANK() OVER (ORDER BY g) ${T} ORDER BY 1`);
W('CUME_DIST', `CUME_DIST() OVER (ORDER BY g) ${T} ORDER BY 1`);
W('NTILE', `NTILE(2) OVER (ORDER BY id) ${T}`);
W('LAG', `LAG(i) OVER (ORDER BY id) ${T}`, `LAG(i,2,0) OVER (ORDER BY id) ${T}`);
W('LEAD', `LEAD(i) OVER (ORDER BY id) ${T}`);
W('FIRST_VALUE', `FIRST_VALUE(i) OVER (ORDER BY id) ${T}`);
W('LAST_VALUE', `LAST_VALUE(i) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) ${T}`);
W('NTH_VALUE', `NTH_VALUE(i,2) OVER (ORDER BY id) ${T}`);
W('SUM OVER', `SUM(i) OVER (PARTITION BY g ORDER BY id) ${T} ORDER BY id`);
W('named WINDOW clause', `SUM(i) OVER w ${T} WINDOW w AS (ORDER BY id)`);
W('STDDEV/VAR/BIT/JSON_ARRAYAGG/GROUP_CONCAT OVER', `STDDEV(i) OVER () ${T}`, `VAR_POP(i) OVER () ${T}`, `BIT_OR(i) OVER () ${T}`, `JSON_ARRAYAGG(i) OVER (ORDER BY id) ${T}`);

// performance schema / misc
f('perf', 'FORMAT_BYTES', `FORMAT_BYTES(5000)`);
f('perf', 'FORMAT_PICO_TIME', `FORMAT_PICO_TIME(5000)`);
f('perf', 'PS_CURRENT_THREAD_ID', `PS_CURRENT_THREAD_ID() > 0`);
f('perf', 'PS_THREAD_ID', `PS_THREAD_ID(1) IS NULL`);
f('misc', 'DEFAULT()', `DEFAULT(i) ${T} WHERE id=1`);
f('misc', 'VALUES() outside upsert', `VALUES(i) ${T} WHERE id=1`);
f('misc', 'NAME_CONST', `NAME_CONST('n', 14)`);
f('misc', 'SLEEP', `SLEEP(0)`);
f('misc', 'UUID', `LENGTH(UUID())`, `IS_UUID(UUID())`);
f('misc', 'UUID_SHORT', `UUID_SHORT() > 0`);
f('misc', 'UUID_TO_BIN', `HEX(UUID_TO_BIN('6ccd780c-baba-1026-9564-5b8c656024db'))`);
f('misc', 'BIN_TO_UUID', `BIN_TO_UUID(UNHEX('6CCD780CBABA102695645B8C656024DB'))`);
f('misc', 'IS_UUID', `IS_UUID('6ccd780c-baba-1026-9564-5b8c656024db')`, `IS_UUID('x')`);
f('misc', 'INET_ATON', `INET_ATON('10.0.5.9')`);
f('misc', 'INET_NTOA', `INET_NTOA(167773449)`);
f('misc', 'INET6_ATON', `HEX(INET6_ATON('::1'))`);
f('misc', 'INET6_NTOA', `INET6_NTOA(INET6_ATON('::1'))`);
f('misc', 'IS_IPV4', `IS_IPV4('1.2.3.4')`);
f('misc', 'IS_IPV4_COMPAT', `IS_IPV4_COMPAT(INET6_ATON('::10.0.5.9'))`);
f('misc', 'IS_IPV4_MAPPED', `IS_IPV4_MAPPED(INET6_ATON('::ffff:10.0.5.9'))`);
f('misc', 'IS_IPV6', `IS_IPV6('::1')`);
f('misc', 'SOURCE_POS_WAIT', `SOURCE_POS_WAIT('x',1,1)`);
f('misc', 'WAIT_FOR_EXECUTED_GTID_SET', `WAIT_FOR_EXECUTED_GTID_SET('', 1)`);
f('misc', 'GTID_SUBSET', `GTID_SUBSET('', '')`);
f('misc', 'GTID_SUBTRACT', `GTID_SUBTRACT('', '')`);
f('misc', '@@ system variable', `@@version_comment IS NOT NULL`, `@@session.sql_mode`, `@@global.max_allowed_packet > 0`);
f('misc', '@user variable', `@undefined_var`);

const FIXTURE = [
  `CREATE TABLE fx (id INT PRIMARY KEY, i INT DEFAULT 7, u INT UNSIGNED, d DECIMAL(10,2), f DOUBLE, s VARCHAR(50), dt DATETIME, da DATE, j JSON, b VARBINARY(20), g CHAR(1))`,
  `INSERT INTO fx VALUES (1,1,1,1.50,1.5,'abc','2024-03-15 13:45:30','2024-03-15','{"a":1,"b":[1,2],"s":"x"}',X'4142','x')`,
  `INSERT INTO fx VALUES (2,3,2,2.25,0.1,'Abd','2024-01-01 00:00:00','2024-01-01','[1]',X'00','y')`,
  `INSERT INTO fx VALUES (3,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,'x')`,
  `INSERT INTO fx VALUES (4,5,4,-3.10,-2.5,'','2023-12-31 23:59:59','2023-12-31','null',X'','y')`,
];

const norm = (v) => v === null ? null : Buffer.isBuffer(v) ? 'x' + v.toString('hex') : typeof v === 'object' ? JSON.stringify(v) : String(v);
async function open(cfg) {
  const c = await mysql.createConnection({ ...cfg, dateStrings: true, supportBigNumbers: true, bigNumberStrings: true, decimalNumbers: false, typeCast: (field, next) => field.type === 'JSON' ? field.string('utf8') : next() });
  try { await c.query('DROP DATABASE IF EXISTS surface_fn'); } catch {}
  await c.query('CREATE DATABASE surface_fn');
  await c.query('USE surface_fn');
  for (const s of FIXTURE) await c.query(s);
  return c;
}
async function run(cfg, state, sql) {
  try {
    const [r, fl] = await state.c.query({ sql, rowsAsArray: true });
    if (!Array.isArray(r)) return { ok: true, rows: [['OK']], types: [] };
    return { ok: true, rows: r.map(x => x.map(norm)), types: fl.map(x => x.columnType), cols: fl.map(x => x.name) };
  } catch (e) {
    if (e.fatal) state.c = await open(cfg);
    return { ok: false, errno: e.errno ?? e.code, msg: e.message };
  }
}
const show = (o) => o.ok ? JSON.stringify(o.rows).slice(0, 300) + ' t=' + JSON.stringify(o.types) : `ERR ${o.errno} ${o.msg.slice(0, 160)}`;
(async () => {
  const mc = { host: '127.0.0.1', port: +(process.env.MYSQL_PORT || 33984), user: 'root', password: process.env.MYSQL_PASSWORD || '' };
  const rc = { host: '127.0.0.1', port, user: 'app', password: 'auditpass' };
  const M = { c: await open(mc) }, R = { c: await open(rc) };
  const csv = ['category,function,supported,same_result,same_type,in_mysql_84,mentioned_in_compat_md,cases,cases_rejected,cases_differing,first_difference'];
  const detail = [];
  for (const [cat, name, qs] of L) {
    let inMy = false, okM = 0, rej = 0, diff = 0, tdiff = 0, first = '';
    for (let q of qs) {
      const sql = /^(SELECT|WITH)\b/i.test(q) ? q : 'SELECT ' + q;
      const [a, b] = [await run(mc, M, sql), await run(rc, R, sql)];
      if (a.ok) { inMy = true; okM++; }
      else if (![1305, 1064].includes(a.errno)) inMy = true;
      let kind = '';
      if (a.ok && !b.ok) { rej++; kind = 'REJECTED'; }
      else if (!a.ok && b.ok) { diff++; kind = 'ACCEPTS_WHAT_MYSQL_REJECTS'; }
      else if (a.ok && b.ok) {
        const uns = /RAND\(|UUID|CONNECTION_ID/.test(sql) && !/>|LENGTH|IS_UUID|LIMIT 0/.test(sql);
        if (!uns && JSON.stringify(a.rows) !== JSON.stringify(b.rows)) { diff++; kind = 'VALUE'; }
        else if (JSON.stringify(a.types) !== JSON.stringify(b.types)) { tdiff++; kind = 'TYPE'; }
      } else if (a.errno !== b.errno) { kind = 'ERRNO'; }
      if (kind) {
        detail.push(`[${name}] ${kind}: ${sql}\n    mysql:   ${show(a)}\n    rustsql: ${show(b)}`);
        if (!first && kind !== 'TYPE' && kind !== 'ERRNO') first = `${kind} ${sql} => my:${a.ok ? JSON.stringify(a.rows).slice(0, 60) : a.errno} rs:${b.ok ? JSON.stringify(b.rows).slice(0, 60) : b.errno + ' ' + b.msg.slice(0, 80)}`;
      }
    }
    const supported = okM === 0 ? (inMy ? 'n/a' : 'n/a') : rej === 0 ? 'yes' : rej >= okM ? 'no' : 'partial';
    const same = supported === 'no' ? 'no' : (diff || rej) ? 'no' : 'yes';
    const bare = name.replace(/\(\)$/, '').replace(/^CAST AS /, '');
    const esc = bare.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const mentioned = new RegExp('`[^`\\n]*(?<![A-Za-z0-9_])' + esc + '(?![A-Za-z0-9_])[^`\\n]*`', 'i').test(compat) ? 'yes' : 'no';
    const q = (s) => '"' + String(s).replace(/"/g, '""').replace(/\n/g, ' ') + '"';
    csv.push([cat, q(name), supported, same, tdiff ? 'no' : 'yes', inMy ? 'yes' : 'no', mentioned, qs.length, rej, diff, q(first)].join(','));
  }
  fs.writeFileSync(path.join(__dirname, 'functions.csv'), csv.join('\n') + '\n');
  fs.writeFileSync(path.join(__dirname, 'functions_detail.txt'), detail.join('\n') + '\n');
  await M.c.query('DROP DATABASE surface_fn');
  await R.c.query('DROP DATABASE surface_fn').catch(() => {});
  M.c.destroy(); R.c.destroy();
  console.log('entries', L.length);
})().catch(e => { console.error(e); process.exit(2); });
