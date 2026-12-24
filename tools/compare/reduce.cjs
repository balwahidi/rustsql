// Shrinks the queries that fuzz.cjs reported to the smallest ones that still differ, one line for each kind of difference.
// node reduce.cjs --port 34100 fuzz_34100_1.jsonl [...] [--max 40] [--skip regex]
const { render, exec, compare, setup, teardown, ddl } = require('./fuzz.cjs');
const fs = require('fs');
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i < 0 ? d : args[i + 1]; };
const MAX = +opt('--max', 40), SKIP = new RegExp(opt('--skip', '^$'));
const files = args.filter((a) => a.endsWith('.jsonl'));
const HIDE = /MYSQL_ERR_ONLY (1235|1267|1270|1271)|^CASE$|^DML_CASE/;
const family = (cls) => cls && (/ERR|TIMEOUT/.test(cls) ? cls : cls === 'FORMAT' || cls === 'AVGPREC' || cls === 'CASE' ? cls : 'ROWS');
const paths = (n, at = []) => typeof n === 'string' || n.lit !== undefined ? [at] : [at, ...n.k.flatMap((c, i) => paths(c, [...at, i]))];
const get = (n, p) => p.reduce((x, i) => x.k[i], n);
const put = (n, p, v) => p.length ? { t: n.t, k: n.k.map((c, i) => i === p[0] ? put(c, p.slice(1), v) : c) } : v;
// Only the operands that the template really uses.
const used = (n) => typeof n === 'string' || n.lit !== undefined ? n : { t: n.t, k: n.k.map((c, i) => new RegExp(`\\$${i}(?!\\d)`).test(n.t) ? used(c) : '1') };
const size = (n) => render(n, null).length;

(async () => {
  const seen = new Map();
  let done = 0;
  for (const f of files) {
    const recs = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.cls && !HIDE.test(r.cls) && !SKIP.test(r.cls + ' ' + r.sql));
    let round = null, conns = null;
    for (const r of recs) {
      if (done >= MAX) break;
      if (round !== r.round) { if (conns) await teardown(conns); conns = await setup(r.sch, { my: `red_${opt('--port')}`, ni: 'red_ni', ix: 'red_ix', an: 'red_an' }); round = r.round; }
      done++;
      const v = r.variant.replace('X-', ''), prep = v.startsWith('prep');
      const key = prep ? 'ix' : v;
      const run = async (c, node) => {
        const params = prep ? [] : null;
        let sql = render(node, params);
        if (r.fixStar) sql = sql.replace('SELECT * AS null', 'SELECT *');
        if (!r.dml) return exec(c, sql, params?.length ? params : undefined);
        await c.query('BEGIN');
        const res = [await exec(c, sql)];
        for (const t of ['t1', 't2']) res.push(await exec(c, `SELECT * FROM ${t} ORDER BY id`));
        await c.query('ROLLBACK');
        return res;
      };
      const differs = async (node) => {
        const m = await run(conns.my, node), x = await run(conns[key], node);
        // Without the ORDER BY at the end the order means nothing.
        if (!r.dml) return compare(m, x, r.ordered && /ORDER BY/.test(node.t ?? ""));
        for (let i = 0; i < 3; i++) { const c = compare(m[i], x[i], true); if (c) return c; }
        return null;
      };
      let node = used(r.node);
      const want = family(await differs(node));
      if (!want) { console.log(`not reproduced: ${r.round}/${r.qi} ${r.variant} ${r.cls}`); continue; }
      for (let again = true; again;) {
        again = false;
        for (const p of paths(node)) {
          let cur; try { cur = get(node, p); } catch { continue; }
          if (cur === undefined || cur === '1' || cur === 'NULL') continue;
          const cands = typeof cur === 'string' || cur.lit !== undefined ? [] : [...cur.k];
          cands.push('1', 'NULL');
          for (const c of cands) {
            const next = put(node, p, c);
            if (size(next) >= size(node) && c !== '1') continue;
            if (family(await differs(next)) === want) { node = next; again = true; break; }
          }
          if (again) break;
        }
      }
      const sql = render(node, null);
      const sig = want + ' ' + sql.replace(/'[^']*'/g, 'S').replace(/\b\d+(\.\d+)?\b/g, 'N').replace(/\b(s|u|i)N?\d+\b/g, 's');
      if (seen.has(sig)) { seen.get(sig).n++; continue; }
      seen.set(sig, { n: 1 });
      const m = await run(conns.my, node), x = await run(conns[key], node);
      const show = (o) => JSON.stringify(Array.isArray(o) ? o[0] : o.rows ? o.rows.slice(0, 5) : o).slice(0, 260);
      console.log(`== ${f.split('_').pop()} ${r.round}/${r.qi} ${r.variant} ${want}\n${sql}\n   M ${show(m)}\n   R ${show(x)}`);
    }
    if (conns) await teardown(conns);
  }
  console.log(`${done} examined, ${seen.size} kinds`);
})().catch((e) => { console.error(e); process.exit(2); });
