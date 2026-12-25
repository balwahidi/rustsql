// Writes src/collation/weights_*.txt: the weights that MySQL 8.4 gives to every character, read with
// WEIGHT_STRING. `node generate.cjs` writes the files, `node generate.cjs --check` compares them.
//
// Needs mysql2 (npm install in tools/compare) and a MySQL 8.4; MYSQL_PORT and MYSQL_PASSWORD as for the
// scripts in tools/compare. MySQL weighs a string character by character: random strings of characters
// from every block have the weights of their characters one after the other (--strings N checks that).
//
// Lines of a file, all numbers in hexadecimal, `a-b` for a range of characters:
//   a-b @lead          `lead` + (c >> 15) and (c & 7fff) | 8000: characters without weights of their own.
//                      Under lead fb00 the number is c - 17000. Characters in no line have the lead fbc0.
//   a-b !              the weights of the parts of a Hangul syllable
//   a-b -              no weight: the character is ignored
//   a-b p[+] [s t]     one weight on each level; with + the first goes up along the range, s and t are
//                      20 and 2 if they are missing
//   a p,.. s,.. t,..   several weights
// The first line has a check sum of all weights, which a test in src/collation computes again.
const fs = require('fs');
const path = require('path');
const mysql = require(path.join(__dirname, '../compare/node_modules/mysql2/promise'));

const OUT = path.join(__dirname, '../../src/collation');
const LAST = 0x10ffff;
const hex = (n) => n.toString(16);
const isSurrogate = (c) => c >= 0xd800 && c <= 0xdfff;

function words(bytes) {
  const out = [];
  for (let i = 0; i < bytes.length; i += 2) out.push(bytes.readUInt16BE(i));
  return out;
}

function levels(all) {
  const out = [[]];
  for (const w of all) {
    if (w === 0) out.push([]);
    else out[out.length - 1].push(w);
  }
  return out;
}

const literal = (cs) => `_utf8mb4 x'${Buffer.from(String.fromCodePoint(...cs)).toString('hex')}'`;

/** The weights of strings under a collation, as arrays of 16-bit numbers. */
async function weigh(c, collation, strings) {
  const out = [];
  for (let at = 0; at < strings.length; at += 2000) {
    const sql = strings
      .slice(at, at + 2000)
      .map((cs) => `SELECT WEIGHT_STRING(${literal(cs)} COLLATE ${collation})`)
      .join(' UNION ALL ');
    const [rows] = await c.query({ sql, rowsAsArray: true });
    for (const [w] of rows) out.push(words(w));
  }
  return out;
}

async function all(c, collation) {
  const chars = [];
  for (let ch = 0; ch <= LAST; ch++) if (!isSurrogate(ch)) chars.push([ch]);
  const weights = await weigh(c, collation, chars);
  const out = new Array(LAST + 1);
  chars.forEach(([ch], i) => (out[ch] = weights[i]));
  return out;
}

/** FNV-1a over the 16-bit weights of every character, each list followed by ffff ffff. */
function checksum(weights) {
  let h = 0xcbf29ce484222325n;
  const add = (w) => {
    h = ((h ^ BigInt(w)) * 0x100000001b3n) & 0xffffffffffffffffn;
  };
  for (const list of weights) {
    if (!list) continue;
    list.forEach(add);
    add(0x1ffff);
  }
  return h.toString(16).padStart(16, '0');
}

function implicit(c) {
  if (c >= 0x17000 && c <= 0x18aff) return [0xfb00, (c - 0x17000) | 0x8000];
  return null;
}

/** The lead of a character without weights of its own, or null. */
function leadOf(c, primaries) {
  if (primaries.length !== 2 || primaries[0] < 0xfb00) return null;
  const tangut = implicit(c);
  if (tangut && primaries[0] === tangut[0] && primaries[1] === tangut[1]) return 0xfb00;
  if (primaries[1] !== ((c & 0x7fff) | 0x8000)) return null;
  return primaries[0] - (c >> 15);
}

function lines(weights, cased) {
  const out = [];
  let run = null;
  const flush = () => {
    if (!run) return;
    const range = run.first === run.last ? hex(run.first) : `${hex(run.first)}-${hex(run.last)}`;
    out.push(`${range} ${run.text(run)}`);
    run = null;
  };
  const jamo = (c) => {
    const s = c - 0xac00;
    const parts = [0x1100 + Math.floor(s / 588), 0x1161 + Math.floor((s % 588) / 28)];
    if (s % 28) parts.push(0x11a7 + (s % 28));
    const lists = parts.map((p) => levels(weights[p]));
    return [0, 1, 2].slice(0, cased ? 3 : 1).map((l) => lists.flatMap((x) => x[l]));
  };
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  for (let c = 0; c <= LAST; c++) {
    if (!weights[c]) continue;
    const [p, s = [0x20], t = [2]] = levels(weights[c]);
    let key;
    let text;
    let step = 0;
    const lead = same(s, [0x20]) && same(t, [2]) ? leadOf(c, p) : null;
    if (lead === 0xfbc0) {
      flush();
      continue;
    } else if (lead !== null) {
      key = `@${hex(lead)}`;
      text = () => key;
    } else if (!p.length && (!s.length || !cased)) {
      key = '-';
      text = () => '-';
    } else if (c >= 0xac00 && c <= 0xd7a3 && same(jamo(c), cased ? [p, s, t] : [p])) {
      key = '!';
      text = () => '!';
    } else if (p.length === 1 && s.length === 1) {
      const rest = s[0] === 0x20 && t[0] === 2 ? '' : ` ${hex(s[0])} ${hex(t[0])}`;
      if (run && run.last === c - 1 && run.rest === rest) {
        const d = p[0] - run.p;
        if ((d === 0 || d === 1) && (run.first === run.last || run.step === d)) step = d;
        else flush();
      } else flush();
      if (run) Object.assign(run, { last: c, p: p[0], step });
      else run = { first: c, last: c, start: p[0], p: p[0], step: 0, rest, text: (r) => `${hex(r.start)}${r.step ? '+' : ''}${r.rest}` };
      continue;
    } else {
      flush();
      const list = [p, s, t].slice(0, cased ? 3 : 1).map((l) => l.map(hex).join(','));
      out.push(`${hex(c)} ${list.join(' ')}`);
      continue;
    }
    if (run && run.last === c - 1 && run.key === key) run.last = c;
    else {
      flush();
      run = { first: c, last: c, key, text };
    }
  }
  flush();
  return out;
}

/** One weight per character: `a-b d` is c + d, `a-b =w` is w for all. Others weigh what they are. */
function generalLines(weights) {
  const out = [];
  let run = null;
  const flush = () => {
    if (!run) return;
    const range = run.first === run.last ? hex(run.first) : `${hex(run.first)}-${hex(run.last)}`;
    out.push(`${range} ${run.key}`);
    run = null;
  };
  for (let c = 0; c <= 0xffff; c++) {
    if (!weights[c]) continue;
    const [w] = weights[c];
    const d = w - c;
    const shift = d < 0 ? `-${hex(-d)}` : `+${hex(d)}`;
    if (run && run.last === c - 1 && (run.key === shift || run.key === `=${hex(w)}`)) run.last = c;
    else if (run && run.last === c - 1 && run.first === run.last && run.w === w) Object.assign(run, { last: c, key: `=${hex(w)}` });
    else {
      flush();
      if (d) run = { first: c, last: c, key: shift, w };
    }
  }
  flush();
  return out;
}

async function strings(c, count) {
  const collations = ['utf8mb4_0900_ai_ci', 'utf8mb4_0900_as_cs', 'utf8mb4_unicode_ci', 'utf8mb4_general_ci'];
  const blocks = [[0x20, 0x7e], [0xa0, 0x24f], [0x300, 0x36f], [0x370, 0x5ff], [0x600, 0x8ff], [0x900, 0xdff], [0xe00, 0xfff], [0x1000, 0x11ff], [0x1780, 0x1bff], [0x1e00, 0x2bff], [0x3000, 0x31ff], [0xa800, 0xabff], [0xac00, 0xd7a3], [0xf900, 0xffff], [0x10000, 0x12000], [0x1d000, 0x1e8ff]];
  const pick = (n) => Math.floor(Math.random() * n);
  let bad = 0;
  for (let done = 0; done < count; done += 1000) {
    const list = Array.from({ length: 1000 }, () => {
      const [from, to] = blocks[pick(blocks.length)];
      return Array.from({ length: 2 + pick(3) }, () => from + pick(to - from + 1));
    });
    for (const collation of collations) {
      const whole = await weigh(c, collation, list);
      const parts = await weigh(c, collation, list.flat().map((ch) => [ch]));
      let at = 0;
      list.forEach((cs, i) => {
        const each = cs.map(() => levels(parts[at++]));
        const joined = each[0].map((_, l) => each.flatMap((x) => x[l]));
        if (JSON.stringify(joined) !== JSON.stringify(levels(whole[i]))) {
          bad++;
          console.log(collation, cs.map(hex).join(' '), 'does not weigh what its characters weigh');
        }
      });
    }
  }
  console.log(`${count} strings, ${bad} differ`);
}

(async () => {
  const c = await mysql.createConnection({
    host: '127.0.0.1',
    port: +(process.env.MYSQL_PORT || 33984),
    user: 'root',
    password: process.env.MYSQL_PASSWORD || '',
    charset: 'utf8mb4_0900_ai_ci',
  });
  const at = process.argv.indexOf('--strings');
  if (at > 0) {
    await strings(c, +process.argv[at + 1]);
    return c.end();
  }
  const check = process.argv.includes('--check');
  const [[{ v }]] = await c.query('SELECT VERSION() v');
  const cased = await all(c, 'utf8mb4_0900_as_cs');
  const plain = await all(c, 'utf8mb4_0900_ai_ci');
  plain.forEach((w, ch) => {
    if (levels(cased[ch])[0].join() !== w.join()) throw new Error(`ai_ci and as_cs differ at ${hex(ch)}`);
  });
  const files = [
    ['weights_0900.txt', 'utf8mb4_0900_as_cs; the first level is utf8mb4_0900_ai_ci', cased, (w) => lines(w, true)],
    ['weights_unicode.txt', 'utf8mb4_unicode_ci', await all(c, 'utf8mb4_unicode_ci'), (w) => lines(w, false)],
    ['weights_general.txt', 'utf8mb4_general_ci', await all(c, 'utf8mb4_general_ci'), generalLines],
  ];
  let changed = false;
  fs.mkdirSync(OUT, { recursive: true });
  for (const [name, title, weights, format] of files) {
    const text = `# ${checksum(weights)}\n# ${title}, from MySQL ${v}. Written by tools/collations/generate.cjs.\n${format(weights).join('\n')}\n`;
    const file = path.join(OUT, name);
    if (check) {
      const same = fs.readFileSync(file, 'utf8').split('\n').slice(2).join() === text.split('\n').slice(2).join();
      console.log(`${name}: ${same ? 'as in MySQL' : 'DIFFERS'}`);
      changed ||= !same;
    } else {
      fs.writeFileSync(file, text);
      console.log(`${name}: ${text.length} bytes, ${text.split('\n').length} lines`);
    }
  }
  await c.end();
  process.exitCode = changed ? 1 : 0;
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
