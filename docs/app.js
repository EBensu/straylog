{
const $ = i => document.getElementById(i);
const esc = s => String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const TX = StraylogText;
let X = TX.tr;
const nf = (v, d = 0) => v.toLocaleString(X.locale, { minimumFractionDigits: d, maximumFractionDigits: d });
const pct = (v, d = 1) => X.pct(nf(v * 100, d));
const pf = p => nf(p, p < 0.01 ? 5 : 3);
const MAX = 25e6;
let model, results, deeplog, demo, sshText, cur = null, sel = null, show = [], cells = [];
const st = { src: 'hdfs', a: { hdfs: 50, self: 50 }, text: '', key: '' };

/* The slider sets α on a log scale for HDFS (0.0001 to 0.1) and the fence factor for unlabelled logs. */
const alpha = () => 10 ** (-4 + st.a.hdfs / 100 * 2.9543);
const ev = e => TX.eventName(e, model, X);

/* ---------- data sources ---------- */
function loadHdfs() {
  return { mode: 'hdfs', key: 'session', what: () => X.what.hdfs, ses: demo.map((d, i) => ({ n: i + 1, seq: d.seq, y: d.y, r: model.score(d.seq) })) };
}
function loadText(text, key, what) {
  const r = Straylog.analyse(text, key, model);
  r.what = what || (() => r.mode === 'hdfs' ? X.what.ownHdfs(nf(r.n)) : X.what.own(nf(r.n), nf(r.tpl.length), nf(r.ses.length), X.count[r.key]));
  return r;
}
const name = s => s.id ?? X.sessionId(s.n);

/* ---------- decision ---------- */
function judge() {
  const c = cur; if (!c) return;
  show = Straylog.flag(c, { alpha: alpha(), sens: st.a.self });
  if (c.mode === 'hdfs') {
    const a = alpha(), [v, ge] = model.cal_sur;                       // alert limit of the order channel
    c.sur = v.find((_, i) => 2 * (1 + ge[i]) / (1 + ge[0]) <= a) ?? Infinity;
    c.top = 4.4;
  } else c.top = show[0].rank || 1;
}
function culprits(s) { // steps drawn in yellow on the wall
  if (!s.on) return () => false;
  if (cur.mode === 'hdfs') {
    const hot = new Set(), a = alpha();
    if (2 * s.r.p1 <= a) { const m = Math.max(...s.r.contrib); s.r.contrib.forEach((v, j) => v >= m * .5 && hot.add(j + 1)); }
    let any = false; const f = (e, i) => (2 * s.r.p2 <= a && s.r.steps[i].s >= cur.sur - 1e-3) || hot.has(e);
    s.seq.forEach((e, i) => any = any || f(e, i));
    return any ? f : () => true;                                      // a missing event: mark the whole session
  }
  const hot = new Set(s.parts.filter(p => p.v >= s.score * .15).map(p => p.t));
  return e => hot.has(e);
}

/* ---------- wall ---------- */
function drawWall() {
  const cv = $('wall'); if (!cur) { cv.hidden = true; return; } cv.hidden = false;
  const W = cv.clientWidth, dpr = Math.min(devicePixelRatio || 1, 2), n = Math.min(show.length, 1200), g = cv.getContext('2d');
  const self = cur.mode !== 'hdfs', H = self ? 44 : 32;
  const rows = Math.min(Math.ceil(n / Math.floor(W / (W < 600 ? 5 : 3.6))), 6), per = Math.max(Math.ceil(n / rows), Math.min(n, 12));
  const cw = Math.min(W / per, 40), ch = rows > 2 ? 3 : self ? 6 : W < 600 ? 3.4 : 8, top = [];
  let hh = 0;                                                         // each row is as tall as its longest session
  for (let k = 0; k < rows; k++) { top.push(hh); hh += Math.min(H, Math.max(...show.slice(k * per, (k + 1) * per).map(s => s.seq.length))) * ch + 14; }
  cv.style.height = hh + 'px'; cv.width = W * dpr; cv.height = hh * dpr; g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, hh);
  cells = { per, cw, top };
  show.slice(0, per * rows).forEach((s, k) => {
    const x = (k % per) * cw, y = top[Math.floor(k / per)], hot = culprits(s), L = s.seq.length, m = Math.min(L, H);
    for (let r = 0; r < m; r++) {
      const i = L > H ? Math.floor(r * L / H) : r, e = s.seq[i], hit = hot(e, i), q = 52 + (e * 47 % 11) * 13;
      g.fillStyle = hit ? '#ffe600' : `rgb(${q},${q},${q - 3})`;
      g.fillRect(x, y + r * ch, Math.max(cw - (cw > 6 ? 1.5 : .7), 1), Math.max(ch - .6, 1));
    }
    if (s === sel) { g.fillStyle = '#fff'; g.fillRect(x, y + m * ch + 2, Math.max(cw - .7, 3), 4); }
  });
}
$('wall').onclick = e => { const b = $('wall').getBoundingClientRect(), k = cells.top.findLastIndex(t => e.clientY - b.top >= t) * cells.per + Math.floor((e.clientX - b.left) / cells.cw); if (show[k]) choose(show[k], true); };

/* ---------- explanation ---------- */
const short = TX.short;
function choose(s, scroll) {
  sel = s; const h = cur.mode === 'hdfs';
  $('did').textContent = name(s);
  $('verdict').textContent = h ? `${s.on ? X.dev : X.normal}, p = ${pf(s.r.p)}` : `${s.on ? X.dev : X.below}, ${X.scoreIs(nf(s.score, 1))}`;
  $('verdict').style.cssText = s.on ? 'background:#ffe600;color:#111;border-color:#111' : '';
  $('truth').hidden = s.y == null; if (s.y != null) $('truth').textContent = X.truth(s.y);
  const rs = TX.reasons(s, cur, X, model, alpha());
  $('why').innerHTML = !s.on && h ? `<p>${X.isNormal}${rs[0] ? ' ' + X.oddest + esc(rs[0]) : ''}</p>` : rs.length > 1 ? '<ul>' + rs.map(r => `<li>${esc(r)}</li>`).join('') + '</ul>' : `<p>${esc(rs[0] || X.none)}</p>`;
  const rl = cur.lines ? Straylog.rules(s.idx.map(i => cur.lines[i])).map(r => ({ t: X.rules[r.k](...r.a.map(v => nf(v))), m: r.m })) : [];
  s.rl = rl;
  $('rules').hidden = !rl.length;
  $('rl').innerHTML = rl.map(r => `<p>${esc(r.t)} ${r.m ? `<a href="https://attack.mitre.org/techniques/${r.m}/">${r.m}</a>` : ''}</p>`).join('');
  s.rs = rs;

  const parts = h ? s.r.contrib.map((v, j) => ({ n: ev(j + 1), v, x: s.r.x[j], m: model.mu[j] })) : s.parts.map(p => ({ n: cur.tpl[p.t], v: p.v, x: p.c, m: p.med, df: p.df }));
  const tot = parts.reduce((a, p) => a + p.v, 0) || 1; parts.sort((a, b) => b.v - a.v);
  $('cs').textContent = h ? X.csH : X.csS;
  $('contrib').innerHTML = parts.slice(0, 6).filter(p => p.v / tot > .005).map((p, i) => `<div class="bar${i < 2 && s.on ? ' hot' : ''}"><span style="overflow-wrap:anywhere">${esc(h ? p.n : short(p.n))}</span><b>${pct(p.v / tot, 0)}</b><i style="--w:${p.v / parts[0].v * 100}%"></i><small>${h ? X.shareH(nf(p.x), nf(p.m, 1)) : X.shareS(nf(p.x), nf(p.m), nf(p.df))}</small></div>`).join('') || `<p>${X.noshare}</p>`;

  $('fs').hidden = !h;
  if (h) {
    const mx = 12, all = s.r.steps, cut = all.length > 60 && !s.full;
    $('flow').innerHTML = all.slice(0, cut ? 60 : undefined).map((q, i) => `<li class="${q.s >= cur.sur - 1e-3 ? 'hot' : ''}"><span class="n">${q.b ? i + 1 : ''}</span><span>${esc(q.b ? ev(q.b) : X.ended)}</span><i style="--w:${Math.min(q.s / mx * 100, 100)}%"></i></li>`).join('') + (cut ? `<li><span></span><button id="more" style="text-align:left;text-decoration:underline">${X.moreSteps(all.length - 60)}</button></li>` : '');
    if (cut) $('more').onclick = () => { s.full = true; choose(s); };
    $('l1').textContent = X.l1(name(s), nf(s.r.spe, 2), nf(s.r.c1.ge), nf(s.r.c1.n));
    $('l2').textContent = X.l2(name(s), nf(s.r.sur, 2), nf(s.r.c2.ge), nf(s.r.c2.n));
    $('l3').textContent = X.l3(name(s), pf(s.r.p1), pf(s.r.p2), pf(s.r.p));
  } else for (const i of ['l1', 'l2', 'l3']) $(i).textContent = '';
  $('ml').textContent = h ? X.mlH : X.mlS;

  $('rs').hidden = !cur.lines;
  if (cur.lines) {
    const best = !h && s.parts[0] ? s.parts[0].t : -1, N = 200, box = $('raw');
    box.replaceChildren(...s.idx.slice(0, N).flatMap((i, k) => { const el = document.createElement(!h && s.seq[k] === best ? 'mark' : 'span'); el.textContent = cur.lines[i]; return [el, '\n']; }), s.idx.length > N ? X.moreLines(nf(s.idx.length - N)) : '');
  }
  for (const b of $('list').children) b.setAttribute('aria-current', show[b.dataset.i] === s);
  drawWall();
  if (scroll) $('detail').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion:reduce)').matches ? 'auto' : 'smooth' });
}
$('copy').onclick = async () => {
  const t = [X.report(name(sel)), $('verdict').textContent, '', ...sel.rs.map(r => '- ' + r), ...(sel.rl || []).map(r => `- ${r.t}${r.m ? ' (' + r.m + ')' : ''}`)].join('\n');
  try { await navigator.clipboard.writeText(t); $('copy').textContent = X.copied; } catch { $('copy').textContent = X.nocopy; }
  setTimeout(() => $('copy').textContent = X.copy, 1600);
};

/* ---------- rendering ---------- */
function render(keep) {
  const has = !!cur; $('work').parentElement.hidden = !has; $('ctl').hidden = !has;
  if (!has) { drawWall(); return; }
  judge(); const on = show.filter(s => s.on).length, h = cur.mode === 'hdfs';
  const N = 300, u = X.count[cur.key];
  $('find').textContent = X.find(nf(show.length), u, on && nf(on), h);
  $('sub').textContent = cur.what();
  $('al').textContent = h ? X.alpha : X.sens;
  $('alpha').value = h ? st.a.hdfs : st.a.self;
  $('ao').textContent = h ? pct(alpha(), 2) : nf(st.a.self) + ' / 100';
  if (cur.ses[0].y != null) { const P = cur.ses.filter(s => s.y).length, tp = cur.ses.filter(s => s.y && s.on).length; $('score').textContent = X.score(P, tp, on - tp); }
  else $('score').textContent = h ? '' : X.nolabel;
  $('lh').textContent = X.heads[cur.key];
  $('ls').textContent = X.top + (show.length > N ? X.topN(N) : '');
  $('list').innerHTML = show.slice(0, N).map((s, i) => `<button data-i="${i}" class="${s.on ? 'on' : ''}"><b>${esc(name(s))}</b><span class="dim">${X.nev(nf(s.seq.length))}</span><i style="--w:${Math.max(1, Math.min(100, s.rank / cur.top * 100))}%"></i></button>`).join('');
  choose(keep && sel && show.includes(sel) ? sel : show.find(s => s.on && s.seq.length > 8) || show[0]);
}
$('list').onclick = e => { const b = e.target.closest('button'); if (b) choose(show[b.dataset.i], innerWidth < 820); };
let raf; $('alpha').oninput = e => { st.a[cur.mode === 'hdfs' ? 'hdfs' : 'self'] = +e.target.value; cancelAnimationFrame(raf); raf = requestAnimationFrame(() => render(true)); };

function open(src) {
  st.src = src; sel = null; cur = null;
  document.querySelectorAll('[role=tab]').forEach(b => b.setAttribute('aria-selected', b.dataset.s === src));
  $('own').hidden = src !== 'own'; $('msg').textContent = '';
  if (src === 'hdfs') cur = loadHdfs();
  if (src === 'ssh') cur = loadText(sshText, 'ip', () => X.what.ssh);
  if (src === 'own') {
    $('find').textContent = X.what.ownTitle; $('sub').textContent = X.what.ownSub;
    if (st.text) return analyse();
  }
  render();
}
function analyse() {
  $('msg').textContent = X.working;
  setTimeout(() => {
    try { cur = loadText(st.text, st.key); $('msg').textContent = ''; } catch (e) { cur = null; $('msg').textContent = X.err[e.message] || e.message; }
    render();
  }, 30);
}
document.querySelectorAll('[role=tab]').forEach(b => b.onclick = () => { history.replaceState(null, '', '#' + b.dataset.s); open(b.dataset.s); });
addEventListener('hashchange', () => { const h = location.hash.slice(1); if (['hdfs', 'ssh', 'own'].includes(h) && h !== st.src) open(h); });
$('run').onclick = () => { st.text = $('paste').value; st.key = $('key').value; analyse(); };
$('pick').onclick = () => $('file').click();
async function take(f) {
  if (!f) return; if (f.size > MAX) { $('msg').textContent = X.err.big; return; }
  st.text = await f.text(); st.key = $('key').value; $('paste').value = st.text.length > 2e5 ? st.text.slice(0, 2e5) : st.text; analyse();
}
$('file').onchange = e => { take(e.target.files[0]); e.target.value = ''; };
$('key').onchange = () => { st.key = $('key').value; if (cur) analyse(); };
const own = $('own'); own.ondragover = e => { e.preventDefault(); own.classList.add('drag'); }; own.ondragleave = () => own.classList.remove('drag');
own.ondrop = e => { e.preventDefault(); own.classList.remove('drag'); take(e.dataTransfer.files[0]); };

/* ---------- evidence section ---------- */
let segA = '0.003';
function proof() {
  const R = results, S = R.methods['Straylog (content + order)'], q = S.at[segA];
  $('kk').textContent = R.k;
  $('pl').textContent = X.pl(nf(R.n_train), nf(R.n_cal), nf(R.n_test_normal), nf(R.n_test_abnormal));
  const nt = X.nums(nf(q.tp), nf(R.n_test_abnormal), pct(+segA));
  $('nums').innerHTML = [pct(q.recall), pct(q.fpr, 2), nf(q.f1, 3)].map((b, i) => `<div><b>${b}</b>${nt[i]}</div>`).join('');
  $('seg').innerHTML = Object.keys(S.at).map(a => `<button aria-pressed="${a === segA}" data-a="${a}">${X.atMost(pct(+a))}</button>`).join('');
  const row = (n, v) => `<tr><td>${esc(n)}</td><td>${pct(v.recall)}</td><td>${pct(v.precision)}</td><td>${nf(v.f1, 3)}</td></tr>`;
  const rows = Object.entries(R.methods).map(([n, m]) => row(X.methods[n] || n, m.at[segA])), D = deeplog, o = D.original;
  rows.splice(1, 0, row(X.deeplog, D.at[segA])); $('tb').innerHTML = rows.join('');
  $('dl').textContent = X.dl(nf(D.params), D.seeds, D.g, pct(o.recall), pct(o.precision), nf(o.f1, 3), nf(o.f1_min, 3), nf(o.f1_max, 3));
  const w = S.at['0.003'], f = R.faithfulness;
  $('lim1').textContent = X.lim1(pct(w.unique_fpr), R.twins);
  $('lim2').textContent = X.lim2(pct(f.ranked[0], 0), pct(f.random[0], 0));
}
$('seg').onclick = e => { const b = e.target.closest('button'); if (b) { segA = b.dataset.a; proof(); } };
function drawCal() {
  const s = $('cal'), W = s.clientWidth, H = 320, l = 52, b = 44, t = 12, r = 14, D = results.conformal, lo = Math.log10(.001), hi = Math.log10(.15);
  const PX = v => l + (Math.log10(v) - lo) / (hi - lo) * (W - l - r), PY = v => H - b - (Math.log10(v) - lo) / (hi - lo) * (H - b - t);
  const tk = [.001, .01, .1];
  s.setAttribute('viewBox', `0 0 ${W} ${H}`);
  s.innerHTML = tk.map(v => `<path d="M${PX(v)} ${t}V${H - b}M${l} ${PY(v)}H${W - r}" stroke="var(--dim)" stroke-opacity=".35"/><text x="${PX(v)}" y="${H - b + 18}" text-anchor="middle">${pct(v)}</text><text x="${l - 8}" y="${PY(v) + 4}" text-anchor="end">${pct(v)}</text>`).join('')
    + `<path d="M${PX(.001)} ${PY(.001)}L${PX(.15)} ${PY(.15)}" stroke="var(--ink)" stroke-width="1.5"/><text x="${PX(.0032)}" y="${PY(.02)}">${X.bound}</text><path d="M${PX(.0075)} ${PY(.0175)}L${PX(.0105)} ${PY(.0115)}" stroke="var(--ink)"/><text x="${(l + W - r) / 2}" y="${H - 6}" text-anchor="middle">${X.axis}</text>`
    + D.map(d => `<circle cx="${PX(d.alpha)}" cy="${PY(d.fpr)}" r="6.5" fill="#ffe600" stroke="#111" stroke-width="1.5"><title>${X.dot(pct(d.alpha), pct(d.fpr, 2))}</title></circle>`).join('');
}

/* ---------- language ----------
   Fixed text is collected from the page once; formulas and text written at run time are left out. */
const fixed = [], norm = t => t.replace(/\s+/g, ' ').trim();
{
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) { const n = w.currentNode, k = norm(n.nodeValue); if (TX.page[k] && !n.parentElement.closest('script,style')) fixed.push([n, 'nodeValue', n.nodeValue, n.nodeValue.replace(/\S[^]*\S|\S/, () => TX.page[k])]); }
  for (const a of ['aria-label', 'placeholder']) for (const e of document.querySelectorAll(`[${a}]`)) { const v = e.getAttribute(a); if (TX.page[v]) fixed.push([e, a, v, TX.page[v]]); }
}
function setLang(l) {
  st.lang = l; X = TX[l]; document.documentElement.lang = l; document.title = X.title;
  for (const [n, a, e, t] of fixed) { const v = l === 'en' ? e : t; a === 'nodeValue' ? n.nodeValue = v : n.setAttribute(a, v); }
  $('lang').textContent = l === 'en' ? 'Türkçe' : 'English'; $('lang').lang = l === 'en' ? 'tr' : 'en';
}
function firstLang() {
  let l = new URLSearchParams(location.search).get('lang');
  try { l = l || localStorage.getItem('straylog-lang'); } catch { }
  return l === 'en' || l === 'tr' ? l : /^tr/i.test(navigator.language) ? 'tr' : 'en';
}
$('lang').onclick = () => {
  setLang(st.lang === 'en' ? 'tr' : 'en');
  try { localStorage.setItem('straylog-lang', st.lang); } catch { }
  if (!model) return;
  proof(); drawCal();
  if (!cur) { $('find').textContent = X.what.ownTitle; $('sub').textContent = X.what.ownSub; $('msg').textContent = ''; }
  render(true);
};

/* ---------- start ---------- */
async function boot() {
  setLang(firstLang());
  try {
    const j = f => fetch('data/' + f).then(r => { if (!r.ok) throw Error(f); return r; });
    const [m, r, g, d, s] = await Promise.all([j('model.json').then(x => x.json()), j('results.json').then(x => x.json()), j('deeplog.json').then(x => x.json()), j('hdfs_sample.json').then(x => x.json()), j('openssh_2k.txt').then(x => x.text())]);
    model = new Straylog.Model(m); results = r; deeplog = g; demo = d; sshText = s;
  } catch (e) { $('sub').textContent = X.err.data; return; }
  const h = location.hash.slice(1);
  proof(); drawCal(); open(['hdfs', 'ssh', 'own'].includes(h) ? h : 'hdfs');
  let w = innerWidth; addEventListener('resize', () => { if (innerWidth !== w) { w = innerWidth; drawWall(); drawCal(); } });
}
boot();
if (window.renderMathInElement) renderMathInElement($('math'), { delimiters: [{ left: '$$', right: '$$', display: true }] });
}
