/* node --test tests/ */
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const S = require('../docs/engine.js'), D = f => path.join(__dirname, '../docs/data', f);
const model = new S.Model(JSON.parse(fs.readFileSync(D('model.json'))));
const lines = f => fs.readFileSync(D(f), 'utf8').split('\n').filter(Boolean);

test('JavaScript and Python give the same p-value', () => {
  for (const r of JSON.parse(fs.readFileSync(path.join(__dirname, 'parity.json')))) {
    const o = model.score(r.seq);
    assert.ok(Math.abs(o.spe - r.spe) < 1e-3 * Math.max(1, r.spe) , `${o.spe} ${r.spe}`);
    assert.ok(Math.abs(o.sur - r.sur) < 1e-4);
    assert.ok(Math.abs(o.p - r.p) < 1e-9, `${o.p} ${r.p}`);
  }
});
test('shares add up to the score', () => {
  const o = model.score([5, 22, 5, 5, 20]);
  assert.ok(Math.abs(o.contrib.reduce((a, b) => a + b) - o.spe) < 1e-9);
});
test('anomalies stand out in the HDFS sample', () => {
  let tp = 0, fp = 0, P = 0;
  for (const s of JSON.parse(fs.readFileSync(D('hdfs_sample.json')))) { P += s.y; if (model.score(s.seq).p <= 0.003) s.y ? tp++ : fp++; }
  console.log({ anomalous: P, tp, fp });
  assert.ok(tp / P >= 0.85 && fp <= 4);
});
test('a raw HDFS line maps to the right event', () => {
  assert.equal(model.event('081109 203518 143 INFO dfs.DataNode$DataXceiver: Receiving block blk_-1608 src: /10.250.19.102:54106 dest: /10.250.19.102:50010'), 5);
  assert.equal(model.event('081109 203518 35 INFO dfs.FSNamesystem: BLOCK* NameSystem.allocateBlock: /mnt/job.jar. blk_-1608'), 22);
  assert.equal(model.event('unrelated line'), null);
});
test('successful and failed logins never share a template', () => {
  const d = S.drain(['Dec 10 09:32:20 h sshd[1]: Accepted password for a from 1.1.1.1 port 1 ssh2', 'Dec 10 09:32:21 h sshd[1]: Failed password for a from 1.1.1.1 port 1 ssh2']);
  assert.notEqual(d.ids[0], d.ids[1]);
  const iso = S.drain(['2025-12-10T09:32:20.123456+03:00 h sshd[1]: Accepted password for a from 1.1.1.1 port 1 ssh2', '2025-12-10T09:32:21.123456+03:00 h sshd[1]: Failed password for a from 1.1.1.1 port 1 ssh2']);
  assert.notEqual(iso.ids[0], iso.ids[1]);
});
test('OpenSSH: the heaviest attacker is ranked at the top', () => {
  const L = lines('openssh_2k.txt'), T = L.map(S.parseTime), d = S.drain(L);
  assert.equal(S.detectKey(L, T), 'ip');
  const ses = S.sessions(L, T, d.ids, 'ip'); S.selfScore(ses, d.templates.length); ses.sort((a, b) => b.score - a.score);
  const th = S.fence(ses.map(s => s.score), 1.5);
  console.log(d.templates.length, 'templates', ses.length, 'sources, limit', th.toFixed(1));
  if (process.env.V) { console.log(d.templates.join('\n')); for (const s of ses) console.log(s.id, s.seq.length, s.score.toFixed(1), S.rules(s.idx.map(i => L[i])).map(r => r.k).join(' | ')); }
  assert.ok(ses.slice(0, 3).some(s => s.id === '183.62.140.253'));
});
test('Apache access log: the scanning address comes first', () => {
  const L = [];
  for (let i = 0; i < 300; i++) L.push(`10.0.0.${i % 20 + 1} - - [10/Dec/2025:06:${String(i / 5 | 0).padStart(2, '0')}:00 +0300] "GET /page${i % 7} HTTP/1.1" 200 ${100 + i}`);
  for (let i = 0; i < 60; i++) L.push(`203.0.113.9 - - [10/Dec/2025:07:00:${String(i).padStart(2, '0')} +0300] "GET /hidden${i}.php HTTP/1.1" 404 153`);
  const T = L.map(S.parseTime), d = S.drain(L), ses = S.sessions(L, T, d.ids, S.detectKey(L, T)); S.selfScore(ses, d.templates.length);
  ses.sort((a, b) => b.score - a.score);
  assert.equal(ses[0].id, '203.0.113.9'); assert.equal(S.rules(ses[0].idx.map(i => L[i]))[0].k, 'scan');
});

test('IPv6 sources are seen; times and version numbers are not addresses', () => {
  assert.equal(S.ipOf('Failed password for root from 2001:DB8::bad port 22 ssh2'), '2001:db8::bad');
  assert.equal(S.ipOf('Dec 10 07:33:00 h sshd[1]: from ::1 port 2'), '::1');
  assert.equal(S.ipOf('src: /10.250.19.102:54106'), '10.250.19.102');
  for (const l of ['Dec 10 07:33:00 h app: started', 'std::vector a::b', 'version 999.1.2.3', 'version 1.2.3.4.5', 'mac aa:bb:cc:dd:ee:01']) assert.equal(S.ipOf(l), undefined, l);
});
test('attack rules: encoded injection, guessing mixed with logins', () => {
  const k = l => S.rules(l).map(r => r.k);
  for (const u of ['/?q=1%27%20UNION%20ALL%20SELECT%201', '/?q=1+union+select+2', '/..%2f..%2fetc/x', '/%253Cscript%253E', '/?u=%24%7Bjndi:ldap://x%7D', "/?id=1'+or+1=1"])
    assert.deepEqual(k([`1.1.1.1 - - [x] "GET ${u} HTTP/1.1" 200 1`]), ['inject'], u);
  assert.deepEqual(k(['1.1.1.1 - - [x] "GET /union/selection?sort=or HTTP/1.1" 200 1']), []);
  const F = 'Failed password for root from 1.1.1.1', A = 'Accepted password for root from 1.1.1.1';
  assert.deepEqual(k([A, F, F, F, A]), ['breach']);
  assert.deepEqual(k([A, F, A, F, A]), []);
});
test('a very large number of sources does not crash', () => {
  const L = Array.from({ length: 150000 }, (_, i) => `10.${i >> 16}.${i >> 8 & 255}.${i & 255} - - [10/Dec/2025:06:00:00 +0300] "GET / HTTP/1.1" 200 1`);
  const r = S.analyse(L.join('\n')), top = S.flag(r);
  assert.equal(top.length, 150000);
});
test('crafted long lines do not stall the engine', () => {
  for (const unit of ['1.', '/a', 'a(', 'a_1-', '%25', '1:']) {
    const L = Array.from({ length: 30 }, (_, i) => `10.0.0.${i % 9 + 1} ${unit.repeat(50000)}`), t = Date.now();
    S.rules(L); S.analyse(L.join('\n'), 'ip');
    assert.ok(Date.now() - t < 5000, unit);
  }
});
test('Turkish and English text is complete', () => {
  const T = require('../docs/text.js'), keys = o => Object.entries(o).flatMap(([k, v]) => v && typeof v === 'object' ? keys(v).map(x => k + '.' + x) : [k]);
  const skip = k => !/^(events|methods)\./.test(k) && k !== 'events' && k !== 'methods';
  assert.deepEqual(keys(T.tr).filter(skip).sort(), keys(T.en).filter(skip).sort());
  for (const e of model.events) assert.ok(T.tr.events[e.id], 'event ' + e.id);
  const html = fs.readFileSync(path.join(__dirname, '../docs/index.html'), 'utf8').replace(/<style[^]*?<\/style>|<script[^]*?<\/script>|<svg[^]*?<\/svg>/g, '').replace(/&amp;/g, '&');
  const body = html.slice(html.indexOf('<body>')).replace(/\$\$.*?\$\$/g, '');
  const seen = new Set([...body.matchAll(/>([^<]+)/g)].map(m => m[1].replace(/\s+/g, ' ').trim()));
  const same = new Set(['Straylog', 'Türkçe', 'Loghub', 'Isolation Forest']);
  for (const t of seen) if (/[a-z]{3}/i.test(t) && !same.has(t)) assert.ok(T.page[t], 'no translation: ' + t);
});
test('the command line finds the attacker and returns 1 with --strict', () => {
  const { spawnSync } = require('child_process'), cli = path.join(__dirname, '../bin/straylog.js');
  const o = spawnSync(process.execPath, [cli, D('openssh_2k.txt'), '--json', '--strict'], { encoding: 'utf8' });
  assert.equal(o.status, 1); assert.equal(JSON.parse(o.stdout).results[0].id, '183.62.140.253');
  assert.equal(spawnSync(process.execPath, [cli, 'missing.log']).status, 2);
});
