// Writes src/regex/properties.txt: which characters have a Unicode property, as the regular expressions
// of MySQL 8.4 see it. `node generate.cjs` writes the file, `node generate.cjs --check` compares it.
//
// Needs mysql2 (npm install in tools/compare) and a MySQL 8.4; MYSQL_PORT and MYSQL_PASSWORD as for the
// scripts in tools/compare.
//
// A line is the names of a property, separated by commas and in lower case without `_`, and then
// numbers in base 36, in turn how many characters do not have it and how many do. A name with a `=`
// before it is one of a script; the first line of a value of General_Category is its short name.
const fs = require('fs');
const path = require('path');
const mysql = require(path.join(__dirname, '../compare/node_modules/mysql2/promise'));

const OUT = path.join(__dirname, '../../src/regex/properties.txt');
const LAST = 0x10ffff;

const CATEGORIES = `Lu Uppercase_Letter|Ll Lowercase_Letter|Lt Titlecase_Letter|Lm Modifier_Letter
Lo Other_Letter|Mn Nonspacing_Mark|Mc Spacing_Mark|Me Enclosing_Mark|Nd Decimal_Number|Nl Letter_Number
No Other_Number|Pc Connector_Punctuation|Pd Dash_Punctuation|Ps Open_Punctuation|Pe Close_Punctuation
Pi Initial_Punctuation|Pf Final_Punctuation|Po Other_Punctuation|Sm Math_Symbol|Sc Currency_Symbol
Sk Modifier_Symbol|So Other_Symbol|Zs Space_Separator|Zl Line_Separator|Zp Paragraph_Separator
Cc Control|Cf Format|Co Private_Use`;
const BINARY = `Alphabetic Alpha|Lowercase Lower|Uppercase Upper|White_Space WSpace Space
Grapheme_Extend Gr_Ext|Hex_Digit Hex|ASCII_Hex_Digit AHex|Emoji|Emoji_Presentation EPres
Extended_Pictographic ExtPict|Ideographic Ideo|Math|Dash|Diacritic Dia|Cased|Case_Ignorable CI
ID_Start IDS|ID_Continue IDC|Quotation_Mark QMark|Variation_Selector VS`;
const SCRIPTS = `Adlam Adlm|Ahom|Anatolian_Hieroglyphs Hluw|Arabic Arab|Armenian Armn|Avestan Avst|Balinese Bali
Bamum Bamu|Bassa_Vah Bass|Batak Batk|Bengali Beng|Bhaiksuki Bhks|Bopomofo Bopo|Brahmi Brah|Braille Brai
Buginese Bugi|Buhid Buhd|Canadian_Aboriginal Cans|Carian Cari|Caucasian_Albanian Aghb|Chakma Cakm|Cham
Cherokee Cher|Chorasmian Chrs|Common Zyyy|Coptic Copt|Cuneiform Xsux|Cypriot Cprt|Cypro_Minoan Cpmn
Cyrillic Cyrl|Deseret Dsrt|Devanagari Deva|Dives_Akuru Diak|Dogra Dogr|Duployan Dupl
Egyptian_Hieroglyphs Egyp|Elbasan Elba|Elymaic Elym|Ethiopic Ethi|Garay Gara|Georgian Geor
Glagolitic Glag|Gothic Goth|Grantha Gran|Greek Grek|Gujarati Gujr|Gunjala_Gondi Gong|Gurmukhi Guru
Gurung_Khema Gukh|Han Hani|Hangul Hang|Hanifi_Rohingya Rohg|Hanunoo Hano|Hatran Hatr|Hebrew Hebr
Hiragana Hira|Imperial_Aramaic Armi|Inherited Zinh|Inscriptional_Pahlavi Phli|Inscriptional_Parthian Prti
Javanese Java|Kaithi Kthi|Kannada Knda|Katakana Kana|Kawi|Kayah_Li Kali|Kharoshthi Khar
Khitan_Small_Script Kits|Khmer Khmr|Khojki Khoj|Khudawadi Sind|Kirat_Rai Krai|Lao Laoo|Latin Latn
Lepcha Lepc|Limbu Limb|Linear_A Lina|Linear_B Linb|Lisu|Lycian Lyci|Lydian Lydi|Mahajani Mahj|Makasar Maka
Malayalam Mlym|Mandaic Mand|Manichaean Mani|Marchen Marc|Masaram_Gondi Gonm|Medefaidrin Medf
Meetei_Mayek Mtei|Mende_Kikakui Mend|Meroitic_Cursive Merc|Meroitic_Hieroglyphs Mero|Miao Plrd|Modi
Mongolian Mong|Mro Mroo|Multani Mult|Myanmar Mymr|Nabataean Nbat|Nag_Mundari Nagm|Nandinagari Nand
New_Tai_Lue Talu|Newa|Nko Nkoo|Nushu Nshu|Nyiakeng_Puachue_Hmong Hmnp|Ogham Ogam|Ol_Chiki Olck|Ol_Onal Onao
Old_Hungarian Hung|Old_Italic Ital|Old_North_Arabian Narb|Old_Permic Perm|Old_Persian Xpeo|Old_Sogdian Sogo
Old_South_Arabian Sarb|Old_Turkic Orkh|Old_Uyghur Ougr|Oriya Orya|Osage Osge|Osmanya Osma
Pahawh_Hmong Hmng|Palmyrene Palm|Pau_Cin_Hau Pauc|Phags_Pa Phag|Phoenician Phnx|Psalter_Pahlavi Phlp
Rejang Rjng|Runic Runr|Samaritan Samr|Saurashtra Saur|Sharada Shrd|Shavian Shaw|Siddham Sidd
SignWriting Sgnw|Sinhala Sinh|Sogdian Sogd|Sora_Sompeng Sora|Soyombo Soyo|Sundanese Sund|Sunuwar Sunu
Syloti_Nagri Sylo|Syriac Syrc|Tagalog Tglg|Tagbanwa Tagb|Tai_Le Tale|Tai_Tham Lana|Tai_Viet Tavt|Takri Takr
Tamil Taml|Tangsa Tnsa|Tangut Tang|Telugu Telu|Thaana Thaa|Thai|Tibetan Tibt|Tifinagh Tfng|Tirhuta Tirh
Todhri Todr|Toto|Tulu_Tigalari Tutg|Ugaritic Ugar|Vai Vaii|Vithkuqi Vith|Wancho Wcho|Warang_Citi Wara
Yezidi Yezi|Yi Yiii|Zanabazar_Square Zanb`;

const names = (list) => list.split(/[|\n]/).map((line) => line.trim().split(' '));

async function main() {
  const c = await mysql.createConnection({
    host: process.env.MYSQL_HOST || '127.0.0.1',
    port: +(process.env.MYSQL_PORT || 3306),
    user: process.env.MYSQL_USER || 'root',
    password: process.env.MYSQL_PASSWORD || '',
    charset: 'utf8mb4_bin',
  });
  const [[{ v, icu }]] = await c.query('SELECT VERSION() AS v, ICU_VERSION() AS icu');
  const blocks = [];
  for (let at = 0; at <= LAST; at += 2048) {
    const block = [];
    for (let ch = at; ch < at + 2048; ch++) if (ch < 0xd800 || ch > 0xdfff) block.push(ch);
    if (block.length) blocks.push(block);
  }
  await c.query('CREATE TEMPORARY TABLE mysql.regex_blocks (id INT PRIMARY KEY, s TEXT CHARACTER SET utf8mb4)');
  for (let i = 0; i < blocks.length; i += 50) {
    const some = blocks.slice(i, i + 50);
    const rows = some.map(
      (b, j) => `(${i + j}, _utf8mb4 x'${Buffer.from(b.map((ch) => String.fromCodePoint(ch)).join('')).toString('hex')}')`,
    );
    await c.query(`INSERT INTO mysql.regex_blocks VALUES ${rows.join(',')}`);
  }
  /** The numbers of the line for a property. */
  async function runs(pattern) {
    const [rows] = await c.query({
      sql: `SELECT HEX(REGEXP_REPLACE(s, ?, '', 1, 0, 'c')) FROM mysql.regex_blocks ORDER BY id`,
      rowsAsArray: true,
      values: [`[^${pattern}]`],
    });
    const out = [];
    let end = 0;
    for (const [hex] of rows) {
      for (const text of Buffer.from(hex, 'hex').toString()) {
        const ch = text.codePointAt(0);
        if (out.length && ch === end) out[out.length - 1]++;
        else out.push(ch - end, 1);
        end = ch + 1;
      }
    }
    return out;
  }
  const lines = [];
  const add = async (all, query, prefix) => {
    const numbers = await runs(query);
    const shown = all.map((n) => prefix + n.replace(/_/g, '').toLowerCase()).join(',');
    lines.push(`${shown} ${numbers.map((n) => n.toString(36)).join(' ')}`);
  };
  for (const n of names(CATEGORIES)) await add(n, `\\p{General_Category=${n[0]}}`, '');
  for (const n of names(BINARY)) await add(n, `\\p{${n[0]}}`, '');
  for (const n of names(SCRIPTS)) await add(n, `\\p{Script=${n[0]}}`, '=');
  const text = `# From MySQL ${v}, ICU ${icu}. Written by tools/regex/generate.cjs.\n${lines.join('\n')}\n`;
  await c.end();
  if (process.argv.includes('--check')) {
    const same = fs.readFileSync(OUT, 'utf8').split('\n').slice(1).join('\n') === text.split('\n').slice(1).join('\n');
    console.log(same ? 'as in MySQL' : 'DIFFERENT');
    process.exitCode = same ? 0 : 1;
  } else {
    fs.writeFileSync(OUT, text);
    console.log(`${lines.length} properties, ${text.length} bytes`);
  }
}
main();
