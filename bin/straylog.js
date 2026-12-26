#!/usr/bin/env node
/* Command line: same engine as the web app, no dependencies.
   Exit code: 0 normal, 1 a known attack pattern was found (only with --strict), 2 error. */
'use strict';
const fs = require('fs'), path = require('path'), { parseArgs } = require('node:util');
const S = require('../docs/engine.js'), T = require('../docs/text.js');

const HELP = {
  tr: `Kullanım: straylog <dosya | -> [seçenekler]

  --key <ip|pid|blk|time>  gruplama (varsayılan: otomatik)
  --sens <0-100>           hassasiyet, etiketsiz loglar için (50)
  --alpha <0-1>            yanlış alarm sınırı, HDFS logları için (0.003)
  --top <n>                gösterilecek en çok sonuç (10)
  --json                   JSON çıktı
  --strict                 bilinen saldırı örüntüsü varsa 1 ile çık
  --lang <tr|en>           dil (varsayılan: sistem dili)

Örnek: straylog /var/log/auth.log --top 5`,
  en: `Usage: straylog <file | -> [options]

  --key <ip|pid|blk|time>  grouping (default: automatic)
  --sens <0-100>           sensitivity, for unlabelled logs (50)
  --alpha <0-1>            false alarm limit, for HDFS logs (0.003)
  --top <n>                maximum results to show (10)
  --json                   JSON output
  --strict                 exit with 1 when a known attack pattern is found
  --lang <tr|en>           language (default: system language)

Example: straylog /var/log/auth.log --top 5`
};
const die = m => { console.error(m); process.exit(2); };

let v, pos;
try {
  ({ values: v, positionals: pos } = parseArgs({
    allowPositionals: true,
    options: {
      key: { type: 'string' }, sens: { type: 'string', default: '50' }, alpha: { type: 'string', default: '0.003' }, top: { type: 'string', default: '10' },
      json: { type: 'boolean' }, strict: { type: 'boolean' }, lang: { type: 'string' }, help: { type: 'boolean', short: 'h' }
    }
  }));
} catch (e) { die(e.message); }
const lang = v.lang || (/^tr/i.test(process.env.LC_ALL || process.env.LANG || '') ? 'tr' : 'en'), X = T[lang];
if (lang !== 'tr' && lang !== 'en') die('--lang tr | en');
if (v.help) { console.log(HELP[lang]); process.exit(0); }
if (pos.length !== 1) die(HELP[lang]);
if (v.key && !['ip', 'pid', 'blk', 'time'].includes(v.key)) die('--key ip | pid | blk | time');
const num = (k, lo, hi) => { const x = Number(v[k]); if (v[k].trim() === '' || !(x >= lo && x <= hi)) die(`--${k} ${lo}-${hi}`); return x; };
const sens = num('sens', 0, 100), alpha = num('alpha', 0, 1), top = num('top', 1, 1e6);

const model = new S.Model(JSON.parse(fs.readFileSync(path.join(__dirname, '../docs/data/model.json'), 'utf8')));
let r;
try { r = S.analyse(fs.readFileSync(pos[0] === '-' ? 0 : pos[0], 'utf8'), v.key, model); } catch (e) { die(X.err[e.message] || e.message); }

const nf = x => x.toLocaleString(X.locale), all = S.flag(r, { alpha, sens });
for (const s of all) s.rules = S.rules(s.idx.map(i => r.lines[i]));
const on = all.filter(s => s.on || s.rules.some(q => q.m)), attack = all.some(s => s.rules.some(q => q.m)); // a source that triggers a rule is listed even when its score is low
const out = on.slice(0, top).map(s => ({
  id: s.id, events: s.seq.length, anomaly: s.on, ...(r.mode === 'hdfs' ? { p: s.r.p } : { score: +s.score.toFixed(2) }),
  attack: s.rules.map(q => ({ technique: q.m || null, text: X.rules[q.k](...q.a.map(nf)) })),
  reasons: T.reasons(s, r, X, model, alpha), first: r.lines[s.idx[0]]
}));

if (v.json) console.log(JSON.stringify({ lines: r.n, grouping: r.key, groups: all.length, flagged: on.length, results: out }, null, 2));
else {
  const tty = process.stdout.isTTY && !process.env.NO_COLOR, c = (k, t) => tty ? `\x1b[${k}m${t}\x1b[0m` : t;
  const safe = t => t.replace(/[\x00-\x1f\x7f-\x9f]/g, '?'); // control characters in a log must not reach the terminal
  const dev = all.filter(s => s.on).length;
  console.log(X.find(nf(all.length), X.count[r.key], dev && nf(dev), r.mode === 'hdfs') + '\n');
  for (const s of out) {
    console.log(c('1;33', safe(s.id)) + c(2, `  ${X.nev(nf(s.events))}, ${'p' in s ? 'p = ' + s.p.toFixed(5) : X.scoreIs(nf(s.score))}`));
    for (const a of s.attack) console.log('  ' + c(31, '! ' + a.text) + (a.technique ? ` [${a.technique}]` : ''));
    for (const q of s.reasons) console.log('  - ' + safe(q));
    console.log();
  }
}
process.exitCode = v.strict && attack ? 1 : 0;
