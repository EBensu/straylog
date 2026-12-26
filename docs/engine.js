/* Straylog engine: parsing, scoring and explanation. The same file runs in the browser and in Node. */
(function (root) {
'use strict';
const TOL = 1e-3;

/* ---------- time ---------- */
const MON = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
function parseTime(l) {
  let m;
  if ((m = /^(\d{2})(\d{2})(\d{2}) (\d{2})(\d{2})(\d{2}) /.exec(l))) return Date.UTC(2000 + +m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  if ((m = /(\d{4})[-/.](\d{2})[-/.](\d{2})[T ](\d{2}):(\d{2}):(\d{2})/.exec(l))) return Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  if ((m = /(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/.exec(l)) && m[2] in MON) return Date.UTC(+m[3], MON[m[2]], +m[1], +m[4], +m[5], +m[6]);
  if ((m = /\b([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})/.exec(l)) && m[1] in MON) return Date.UTC(2000, MON[m[1]], +m[2], +m[3], +m[4], +m[5]);
  if ((m = /(\d{2})[./](\d{2})[./](\d{4})[ T](\d{2}):(\d{2}):(\d{2})/.exec(l))) return Date.UTC(+m[3], m[2] - 1, +m[1], +m[4], +m[5], +m[6]);
  return null;
}

/* ---------- addresses ----------
   To avoid matching a time such as 07:33:00, IPv6 must contain :: or have eight full groups. */
const V4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d)/;
const V6 = /(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi;
const isV6 = c => /\d/.test(c) && (c.split('::').length === 2 || /^(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$/i.test(c));
function ipOf(l) {
  const m = V4.exec(l); if (m) return m[0];
  const c = (l.match(V6) || []).find(isV6); return c && c.toLowerCase();
}

/* ---------- template extraction (Drain approach) ----------
   Lines are grouped by length and first word. Lines above the similarity
   threshold merge into one template and the words that differ become <*>. */
function message(l) {
  return l
    .replace(/^\d{6} \d{6} \d+ /, '')
    .replace(/^[A-Z][a-z]{2} +\d+ [\d:]+ \S+ /, '')
    .replace(/^\[?\d{4}[-/.]\d{2}[-/.]\d{2}[T ][\d:.,]+(?:Z|[+-]\d{2}:?\d{2})?\]? */, '')
    .replace(/^(?!(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL) )\S+ (?=[\w.\/()-]+\[\d+\]: )/i, '') // syslog with ISO dates: host name
    .replace(/^(\S+) \S+ \S+ \[[^\]]+\] /, '$1 ');
}
function mask(l) {
  return message(l)
    .replace(/blk_-?\d+/g, '<*>')
    .replace(/" (\d{3}) /g, '" status:$1 ')
    .replace(/\b[0-9a-f]{8}-[0-9a-f-]{27}\b/gi, '<*>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, '<IP>')
    .replace(V6, c => isV6(c) ? '<IP>' : c)
    .replace(/\b0x[0-9a-f]+\b/gi, '<*>')
    .replace(/status:(\d{3})/g, (_, d) => 'status:' + d.replace(/\d/g, c => 'abcdefghij'[c]))
    .replace(/\d+/g, '<*>');
}
const unmask = t => t.replace(/status:([a-j]{3})/g, (_, s) => 'status:' + [...s].map(c => 'abcdefghij'.indexOf(c)).join(''));
function drain(lines, sim = 0.6) {
  const buckets = new Map(), templates = [], ids = new Array(lines.length);
  for (let i = 0; i < lines.length; i++) {
    const tok = mask(lines[i]).split(/\s+/).filter(Boolean).slice(0, 60);
    // The first word of a message (Failed, Accepted ...) carries meaning; lines never merge across it.
    const head = /\[<\*>\]:$/.test(tok[0] || '') ? tok[0] + ' ' + tok[1] : tok[0] || '';
    const key = tok.length + '|' + head;
    let list = buckets.get(key);
    if (!list) buckets.set(key, list = []);
    let best = null, bs = -1;
    for (const t of list) {
      let same = 0;
      for (let j = 0; j < tok.length; j++) if (t.tok[j] === tok[j]) same++;
      const hasStatus = tok.find(x => x.startsWith('status:')), ts = t.tok.find(x => x.startsWith('status:'));
      if (hasStatus !== ts) continue;
      const s = tok.length ? same / tok.length : 1;
      if (s > bs) { bs = s; best = t; }
    }
    if (!best || bs < sim) { best = { tok, id: templates.length }; list.push(best); templates.push(best); }
    else for (let j = 0; j < tok.length; j++) if (best.tok[j] !== tok[j]) best.tok[j] = '<*>';
    ids[i] = best.id;
  }
  return { ids, templates: templates.map(t => unmask(t.tok.join(' ')) || '(empty line)') };
}

/* ---------- grouping ---------- */
const RX = { pid: /\b([\w.\/()-]{1,80}\[\d{1,10}\])/, blk: /blk_-?\d+/g };
function keysFor(lines, times, kind) {
  if (kind === 'blk') return lines.map(l => [...new Set(l.match(RX.blk) || [])]);
  if (kind === 'pid') return lines.map(l => { const m = RX.pid.exec(l); return m ? [m[1]] : []; });
  if (kind === 'ip') {
    // A line without an address takes the address seen in the same process.
    const own = lines.map(ipOf), pid = lines.map(l => (RX.pid.exec(l) || [])[1]), map = new Map();
    own.forEach((ip, i) => { if (ip && pid[i] && !map.has(pid[i])) map.set(pid[i], ip); });
    return own.map((ip, i) => ip ? [ip] : map.has(pid[i]) ? [map.get(pid[i])] : []);
  }
  let lo = Infinity, hi = -Infinity;
  for (const t of times) if (t != null) { if (t < lo) lo = t; if (t > hi) hi = t; }
  const step = [1, 5, 15, 60, 360, 1440, 10080].map(x => x * 6e4).find(s => (hi - lo) / s <= 300) || 864e6;
  return times.map(t => t == null ? [] : [new Date(Math.floor(t / step) * step).toISOString().slice(0, 16).replace('T', ' ')]);
}
function detectKey(lines, times) {
  for (const k of ['blk', 'ip', 'pid', 'time']) {
    const ks = keysFor(lines, times, k);
    if (ks.filter(x => x.length).length >= lines.length * 0.5 && new Set(ks.flat()).size >= 5) return k;
  }
  return null;
}
function sessions(lines, times, ev, kind) {
  const map = new Map(), ks = keysFor(lines, times, kind);
  lines.forEach((l, i) => {
    for (const k of ks[i]) {
      let s = map.get(k);
      if (!s) map.set(k, s = { id: k, idx: [], seq: [] });
      s.idx.push(i); s.seq.push(ev[i]);
    }
  });
  return [...map.values()];
}

/* ---------- trained model (HDFS) ---------- */
class Model {
  constructor(j) { Object.assign(this, j); this.rx = j.events.map(e => [e.id, new RegExp(e.re)]); this.name = {}; j.events.forEach(e => this.name[e.id] = e.name); }
  event(l) { for (const [i, r] of this.rx) if (r.test(l)) return i; return null; }
  counts(seq) { const x = new Array(30).fill(0); for (const e of seq) x[e - 1]++; return x; }
  residual(x) {
    const z = x.map((v, j) => (v - this.mu[j]) / this.sd[j]);
    return this.R[0].map((_, j) => { let s = 0; for (let i = 0; i < 30; i++) s += z[i] * this.R[i][j]; return s; });
  }
  steps(seq) { const a = [0, ...seq], b = [...seq, 0]; return a.map((p, i) => ({ a: p, b: b[i], s: this.nll[p][b[i]], n: this.T[p][b[i]], from: this.T[p].reduce((x, y) => x + y, 0) })); }
  pvalue([v, ge], s) { let lo = 0, hi = v.length; const q = s - TOL; while (lo < hi) { const m = lo + hi >> 1; v[m] < q ? lo = m + 1 : hi = m; } return { p: (1 + ge[lo]) / (1 + ge[0]), ge: ge[lo], n: ge[0] }; }
  nearest(x) { let b = null, bd = Infinity; for (const p of this.prototypes) { let d = 0; for (let j = 0; j < 30; j++) d += Math.abs(p[j] - x[j]); if (d < bd) { bd = d; b = p; } } return b; }
  score(seq) {
    const x = this.counts(seq), r = this.residual(x), contrib = r.map(v => v * v), spe = contrib.reduce((a, b) => a + b, 0);
    const steps = this.steps(seq), sur = steps.reduce((m, s) => Math.max(m, s.s), -Infinity);
    const c1 = this.pvalue(this.cal_spe, spe), c2 = this.pvalue(this.cal_sur, sur);
    return { x, contrib, spe, sur, steps, c1, c2, p1: c1.p, p2: c2.p, p: Math.min(1, 2 * Math.min(c1.p, c2.p)) };
  }
}

/* ---------- unlabelled logs: comparison with the data itself ----------
   y = log2(1+count); z = (y - median) / max(1.4826·MAD, 0.5), excess only;
   share = idf · z². The score is the sum of the shares, so the explanation is complete. */
const median = a => { const b = [...a].sort((x, y) => x - y), m = b.length >> 1; return b.length % 2 ? b[m] : (b[m - 1] + b[m]) / 2; };
function selfScore(ses, nT) {
  const n = ses.length, cs = ses.map(s => { const c = new Map(); for (const e of s.seq) c.set(e, (c.get(e) || 0) + 1); return c; });
  const st = [], df = new Array(nT).fill(0);
  for (const c of cs) for (const t of c.keys()) df[t]++;
  for (let t = 0; t < nT; t++) {
    // A template found in fewer than half the groups has median and MAD zero, so sorting is skipped.
    if (n - df[t] > n / 2 + 1) { st.push({ med: 0, s: 0.5, df: df[t] }); continue; }
    const y = cs.map(c => Math.log2(1 + (c.get(t) || 0))), med = median(y), mad = median(y.map(v => Math.abs(v - med)));
    st.push({ med, s: Math.max(1.4826 * mad, 0.5), df: df[t] });
  }
  ses.forEach((s, i) => {
    s.parts = [...cs[i]].map(([t, c]) => {
      const q = st[t], z = Math.max(0, (Math.log2(1 + c) - q.med) / q.s), w = 1 + Math.log((1 + n) / (1 + q.df));
      return { t, c, med: Math.round(2 ** q.med - 1), df: q.df, z, w, v: w * z * z };
    }).sort((a, b) => b.v - a.v);
    s.score = s.parts.reduce((a, p) => a + p.v, 0);
  });
  return st;
}
function fence(scores, c) {
  const b = [...scores].sort((x, y) => x - y), q = p => b[Math.floor(p * (b.length - 1))];
  return q(0.75) + c * Math.max(q(0.75) - q(0.25), 1e-9);
}

/* ---------- known attack patterns (a rule layer, not the model) ----------
   Returns { k: rule, a: numbers for the sentence, m: MITRE ATT&CK technique } */
function decode(l) { // also undoes double encoding: %2527 -> %27 -> '
  for (let i = 0; i < 2 && /%[0-9a-f]{2}/i.test(l); i++) l = l.replace(/%([0-7][0-9a-f])/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return l.replace(/\+/g, ' ');
}
const INJECT = /\bunion\s+(?:all\s+)?select\b|'\s*or\s+'?\d+'?\s*=\s*'?\d|\b(?:sleep|benchmark)\(\d|\.\.[\/\\]\.\.|<script\b|\/etc\/passwd|\$\{jndi:/i;
function rules(ls) {
  const out = [], users = new Set(), paths = new Set(); let fail = 0, run = 0, breach = 0, dns = 0, nf = 0, inj = 0;
  for (const l of ls) {
    let m;
    if (/Failed password/.test(l)) { m = /message repeated (\d+) times/.exec(l); const c = m ? +m[1] : 1; fail += c; run += c; }
    if ((m = /(?:Failed password for (?:invalid user )?|Invalid user )(\S+) from/.exec(l))) users.add(m[1]);
    if (/Accepted (?:password|publickey)/.test(l)) { breach = Math.max(breach, run); run = 0; }
    if (/POSSIBLE BREAK-IN/.test(l)) dns++;
    if ((m = /"[A-Z]+ (\S+)[^"]*" (\d{3})/.exec(l))) {
      if (/^40[134]$/.test(m[2])) { nf++; paths.add(m[1]); }
    }
    if (INJECT.test(decode(l))) inj++;
  }
  if (breach >= 3) out.push({ k: 'breach', a: [breach], m: 'T1078' });
  if (fail >= 5) out.push({ k: 'brute', a: [fail, users.size], m: 'T1110' });
  if (inj) out.push({ k: 'inject', a: [inj], m: 'T1190' });
  if (paths.size >= 15) out.push({ k: 'scan', a: [paths.size, nf], m: 'T1595' });
  if (dns) out.push({ k: 'dns', a: [], m: '' });
  return out;
}

/* ---------- end-to-end analysis ----------
   The interface and the command line share this path. Error messages are codes: few, nokey, groups. */
function analyse(text, key, model) {
  const lines = text.split(/\r?\n/).filter(l => l.trim()), times = lines.map(parseTime), n = lines.length;
  if (n < 20) throw Error('few');
  key = key || detectKey(lines, times);
  if (!key) throw Error('nokey');
  if (key === 'blk' && model) {
    const e = lines.map(l => model.event(l)), keep = lines.map((_, i) => i).filter(i => e[i]);
    if (keep.length / n > 0.9) {
      const L = keep.map(i => lines[i]), ses = sessions(L, keep.map(i => times[i]), keep.map(i => e[i]), 'blk');
      ses.forEach(s => s.r = model.score(s.seq));
      return { mode: 'hdfs', key: 'session', ses, lines: L, n };
    }
  }
  const d = drain(lines), ses = sessions(lines, times, d.ids, key);
  if (ses.length < 5) throw Error('groups');
  selfScore(ses, d.templates.length);
  return { mode: 'self', key, ses, lines, tpl: d.templates, n };
}
/* Sensitivity 0-100 maps to an interquartile fence factor (4.0 to 0.2). */
function flag(r, { alpha = 0.003, sens = 50 } = {}) {
  if (r.mode === 'hdfs') r.ses.forEach(s => { s.on = s.r.p <= alpha; s.rank = -Math.log10(s.r.p) + 1e-6 * Math.min(s.r.spe, 1e4); });
  else {
    r.th = fence(r.ses.map(s => s.score), 4 - sens / 100 * 3.8);
    r.ses.forEach(s => { s.on = s.score > r.th; s.rank = s.score; });
  }
  return [...r.ses].sort((x, y) => y.rank - x.rank);
}

const api = { parseTime, drain, detectKey, sessions, Model, selfScore, fence, rules, mask, ipOf, analyse, flag };
if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.Straylog = api;
})(typeof self !== 'undefined' ? self : this);
