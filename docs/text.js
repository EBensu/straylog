/* Turkish and English text. The interface and the command line share these sentences. */
(function (root) {
'use strict';
const tr = {
  locale: 'tr-TR', pct: s => '%' + s, title: 'Straylog log analizi',
  boundary: 'Oturum sınırı',
  events: {
    1: 'Var olan blok yeniden eklenmeye çalışıldı', 2: 'Blok doğrulaması başarılı', 3: 'Blok istemciye sunuldu', 4: 'Blok sunulurken istisna oluştu',
    5: 'Blok alımı başladı', 6: 'Kopyalanan blok alındı', 7: 'Blok yazımı istisnayla kesildi', 8: 'Paket yanıtlayıcı yarıda kesildi',
    9: 'Blok tam olarak alındı', 10: 'Paket yanıtlayıcı istisna verdi', 11: 'Paket yanıtlayıcı işini bitirdi', 12: 'Blok kopyaya yazılırken istisna oluştu',
    13: 'Blok için boş paket geldi', 14: 'Blok alımında istisna oluştu', 15: 'Blok dosyasının konumu değiştirildi', 16: 'Blok başka düğüme aktarıldı',
    17: 'Blok aktarımı başarısız oldu', 18: 'Blok aktarımı başlatıldı', 19: 'Blok yeniden açıldı', 20: 'Blok silinirken beklenmeyen hata',
    21: 'Blok dosyası silindi', 22: 'Yeni blok ayrıldı', 23: 'Blok silinecekler listesine eklendi', 24: 'Sahipsiz blok kopyalama sırasından çıkarıldı',
    25: 'Düğümden bloğu kopyalaması istendi', 26: 'Kopya, blok haritasına işlendi', 27: 'Aynı kopya için tekrar kayıt isteği', 28: 'Hiçbir dosyaya ait olmayan blok kaydı geldi',
    29: 'Kopyalama zaman aşımına uğradı', 30: 'Düğümden bloğu silmesi istendi'
  },
  count: { session: 'oturum', ip: 'kaynak', pid: 'süreç', blk: 'blok', time: 'zaman aralığı' },
  heads: { session: 'Oturumlar', ip: 'Kaynak adresler', pid: 'Süreçler', blk: 'Bloklar', time: 'Zaman aralıkları' },
  sessionId: i => `Oturum ${i}`,
  err: {
    few: 'En az 20 satır gerekli.',
    nokey: 'Satırlarda IP, süreç, blok numarası ya da tanınan bir tarih bulunamadı. Gruplama seçilerek yeniden denenebilir.',
    groups: 'Bu gruplamayla karşılaştırma yapacak kadar farklı kaynak yok (en az 5).',
    big: 'Dosya 25 MB sınırını aşıyor. Daha kısa bir zaman aralığı seçilebilir.',
    data: 'Veri dosyaları yüklenemedi. Yerelde açılıyorsa klasörde “python -m http.server” çalıştırılmalı.'
  },
  what: {
    hdfs: 'Hadoop dosya sisteminden 280 blok oturumu. Modelin hiç görmediği test kümesinden rastgele seçildi, gerçek etiketleri biliniyor.',
    ssh: 'Gerçek bir SSH sunucusunun 2.000 satırı, 10 Aralık, yaklaşık dört saat. Etiket yok; her kaynak adres diğerleriyle karşılaştırılıyor.',
    ownHdfs: n => `${n} HDFS satırı eğitilmiş modelle incelendi. Yarım kalmış oturumlar da sapma görünür.`,
    own: (n, t, g, u) => `${n} satır, ${t} şablon, ${g} ${u}. Her biri diğerleriyle karşılaştırıldı.`,
    ownTitle: 'Kendi logunu incele',
    ownSub: 'Biçim ve gruplama kendiliğinden bulunur. En iyi sonuç, normal çalışmanın çoğunlukta olduğu kayıtlarda alınır.'
  },
  find: (n, u, k, h) => k ? `${n} ${u} içinden ${k} tanesi ${h ? 'normalden sapıyor' : 'diğerlerinden ayrışıyor'}` : `${n} ${u} içinde sınırı aşan yok`,
  alpha: 'Kabul edilen yanlış alarm oranı', sens: 'Hassasiyet',
  score: (P, tp, fp) => `${P} gerçek anomaliden ${tp} yakalandı, ${fp} yanlış alarm`, nolabel: 'Bu veride etiket yok; sonuç inceleme önceliğidir.',
  top: 'En olağandışı olan en üstte', topN: n => `, ilk ${n} gösteriliyor`, nev: n => `${n} olay`,
  dev: 'Sapma', normal: 'Normal', below: 'Sınırın altında', scoreIs: v => `skor ${v}`,
  truth: y => 'Gerçek etiket: ' + (y ? 'anormal' : 'normal'),
  isNormal: 'Bu oturum seçilen sınırda normal sayılıyor.', oddest: 'En sıra dışı yanı: ', none: 'Belirgin bir fark yok.', noshare: 'Belirgin pay yok.',
  csH: 'İçerik skoruna pay. Bir olayın eksikliği, onunla birlikte görülmesi beklenen olaylara da pay yazabilir.', csS: 'Skora pay. Payların toplamı tam olarak skoru verir.',
  shareH: (x, m) => `Bu oturumda ${x}, normal ortalama ${m}`, shareS: (x, m, d) => `Bu grupta ${x}, ortanca ${m}, ${d} grupta görülüyor`,
  ended: 'Oturum bitti', moreSteps: n => `Kalan ${n} adımı göster`, moreLines: n => `… ${n} satır daha`,
  l1: (id, v, g, n) => `${id}: SPE = ${v}, en az bu kadar uzak ${g} / ${n} kalibrasyon oturumu var.`,
  l2: (id, v, g, n) => `${id}: s = ${v}, en az bu kadar şaşırtıcı ${g} / ${n} oturum var.`,
  l3: (id, a, b, p) => `${id}: p₁ = ${a}, p₂ = ${b}, sonuç p = ${p}.`,
  mlH: 'Formüllerin altındaki sayılar seçili oturumdan gelir.', mlS: 'Etiketsiz logda yalnız son adım kullanılır.',
  copy: 'Açıklamayı kopyala', copied: 'Kopyalandı', nocopy: 'Kopyalanamadı', report: id => `Straylog raporu: ${id}`, working: 'İnceleniyor…',
  pl: (a, b, c, d) => `Model ${a} normal oturumla eğitildi, ${b} oturumla kalibre edildi. Test: hiç görmediği ${c} normal ve ${d} anormal oturum. Bileşen sayısı test sonucuna bakmadan seçildi.`,
  nums: (tp, n, a) => [`anomali yakalandı (${tp} / ${n})`, `yanlış alarm; izin verilen ${a}`, 'F1, kesinlik ile yakalamanın ortak ölçüsü'],
  atMost: a => `en çok ${a}`, methods: {
    'Straylog (content + order)': 'Straylog (içerik + sıra)',
    'Content only (PCA residual)': 'Yalnız içerik (PCA artığı)',
    'Order only (Markov)': 'Yalnız sıra (Markov)',
    'Count of unseen transitions': 'Görülmemiş geçiş sayısı',
    'Session length only': 'Yalnız oturum uzunluğu'
  }, deeplog: 'DeepLog (LSTM)',
  dl: (p, s, g, r, q, f, lo, hi) => `DeepLog, açık uygulamasındaki ayarlarla yeniden eğitildi (${p} parametre, ${s} tohumun ortalaması). Kendi kuralıyla (ilk ${g} tahmin) yakalama ${r}, kesinlik ${q}, F1 ${f} (${lo} ile ${hi} arası).`,
  lim1: (u, n) => `Tekrar eden oturumlar bir kez sayılırsa %0,3 sınırında yanlış alarm ${u} olur: model sık görülen normali iyi tanır, nadir normal kalıplarda daha çok yanılır. ${n} anormal oturum ise normal bir oturumla birebir aynıdır; yalnız olay dizisine bakan hiçbir yöntem bunları ayıramaz.`,
  lim2: (a, b) => `Açıklama da ölçüldü. İçerik alarmı veren oturumlarda en çok pay alan farkı normale çekmek alarmların ${a} kadarını söndürüyor; rastgele bir farkı çekmek ${b}. Yani asıl bilgi en yakın normalle farkta, payların sıralaması buna sınırlı katkı veriyor.`,
  bound: 'güvence sınırı', axis: 'istenen sınır α (dikey: ölçülen)', dot: (a, b) => `istenen ${a}, ölçülen ${b}`,
  only: (t, c, k) => `“${t}” satırı ${c} kez geçiyor ve başka hiçbir ${{ ip: 'kaynakta', pid: 'süreçte', blk: 'blokta', time: 'aralıkta' }[k]} yok.`,
  more: (t, c, m) => `“${t}” satırı ${c} kez geçiyor; tipik değer ${m}.`,
  seenN: n => `yalnız ${n} kez görüldü`, never: 'hiç görülmedi',
  ends: (a, n, s) => `Oturum “${a}” olayıyla bitiyor. Eğitimde bu olay ${n} kez geçti, böyle bir bitiş ${s}.`,
  starts: (b, s) => `Oturum “${b}” olayıyla başlıyor. Eğitimde böyle bir başlangıç ${s}.`,
  unseen: a => `“${a}” olayı eğitimde hiç görülmedi.`,
  follows: (a, b, n, s) => `“${a}” olayından hemen sonra “${b}” geliyor. Eğitimde ilk olay ${n} kez geçti, bu sıralama ${s}.`,
  missing: (e, n) => `“${e}” olayı eksik; en yakın normal oturumda ${n} kez var.`,
  extra: (e, v) => `“${e}” olayı ${v} kez var; en yakın normal oturumda hiç yok.`,
  differs: (e, v, n) => `“${e}” olayı ${v} kez var; en yakın normal oturumda ${n} kez.`,
  rules: {
    brute: (n, u) => `Parola deneme örüntüsü: ${n} başarısız giriş, ${u} farklı kullanıcı adı.`,
    breach: n => `${n} başarısız denemenin ardından giriş başarılı oldu. Öncelikle bu kaynak incelenmeli.`,
    dns: () => 'Kaynağın adı ile adresi birbirini doğrulamıyor (ters DNS uyarısı).',
    scan: (p, n) => `Tarama örüntüsü: ${p} farklı adrese ${n} reddedilen istek.`,
    inject: n => `${n} satırda enjeksiyon ya da dizin aşma kalıbı var.`
  }
};
const en = {
  locale: 'en-GB', pct: s => s + '%', title: 'Straylog log analysis', boundary: 'Session boundary',
  events: {}, // English event names come from model.json
  count: { session: 'sessions', ip: 'sources', pid: 'processes', blk: 'blocks', time: 'time windows' },
  heads: { session: 'Sessions', ip: 'Source addresses', pid: 'Processes', blk: 'Blocks', time: 'Time windows' },
  sessionId: i => `Session ${i}`,
  err: {
    few: 'At least 20 lines are needed.',
    nokey: 'No IP, process, block number or known date format was found. Choose a grouping and try again.',
    groups: 'This grouping gives too few distinct sources to compare (at least 5).',
    big: 'The file is over the 25 MB limit. Try a shorter time range.',
    data: 'Data files could not be loaded. If running locally, start “python -m http.server” in this folder.'
  },
  what: {
    hdfs: '280 block sessions from the Hadoop file system, drawn at random from a test set the model never saw. The true labels are known.',
    ssh: '2,000 lines from a real SSH server, 10 December, about four hours. There are no labels; each source address is compared with the others.',
    ownHdfs: n => `${n} HDFS lines checked with the trained model. Sessions that are cut off also look anomalous.`,
    own: (n, t, g, u) => `${n} lines, ${t} templates, ${g} ${u}. Each one was compared with the others.`,
    ownTitle: 'Inspect your own log',
    ownSub: 'Format and grouping are detected automatically. Results are best when most of the log is normal activity.'
  },
  find: (n, u, k, h) => k ? `${k} of ${n} ${u} ${h ? 'deviate from normal' : 'stand out from the rest'}` : `None of the ${n} ${u} cross the limit`,
  alpha: 'Accepted false alarm rate', sens: 'Sensitivity',
  score: (P, tp, fp) => `${tp} of ${P} true anomalies caught, ${fp} false alarms`, nolabel: 'This data has no labels; the result is an order for review.',
  top: 'Most unusual first', topN: n => `, showing the first ${n}`, nev: n => `${n} events`,
  dev: 'Anomaly', normal: 'Normal', below: 'Below the limit', scoreIs: v => `score ${v}`,
  truth: y => 'True label: ' + (y ? 'anomalous' : 'normal'),
  isNormal: 'This session counts as normal at the chosen limit.', oddest: 'Its most unusual aspect: ', none: 'No clear difference.', noshare: 'No clear share.',
  csH: 'Share of the content score. When an event is missing, events expected alongside it can also take a share.', csS: 'Share of the score. The shares add up exactly to the score.',
  shareH: (x, m) => `${x} in this session, normal average ${m}`, shareS: (x, m, d) => `${x} in this group, median ${m}, seen in ${d} groups`,
  ended: 'Session ended', moreSteps: n => `Show the remaining ${n} steps`, moreLines: n => `… ${n} more lines`,
  l1: (id, v, g, n) => `${id}: SPE = ${v}; ${g} of ${n} calibration sessions are at least this far out.`,
  l2: (id, v, g, n) => `${id}: s = ${v}; ${g} of ${n} sessions are at least this surprising.`,
  l3: (id, a, b, p) => `${id}: p₁ = ${a}, p₂ = ${b}, final p = ${p}.`,
  mlH: 'The numbers under the formulas come from the selected session.', mlS: 'Only the last step applies to unlabelled logs.',
  copy: 'Copy explanation', copied: 'Copied', nocopy: 'Could not copy', report: id => `Straylog report: ${id}`, working: 'Working…',
  pl: (a, b, c, d) => `Trained on ${a} normal sessions and calibrated on ${b}. Tested on ${c} normal and ${d} anomalous sessions it had never seen. The number of components was chosen without looking at test results.`,
  nums: (tp, n, a) => [`of anomalies caught (${tp} / ${n})`, `false alarms; ${a} allowed`, 'F1, combining precision and recall'],
  atMost: a => `at most ${a}`, deeplog: 'DeepLog (LSTM)',
  methods: {},
  dl: (p, s, g, r, q, f, lo, hi) => `DeepLog was retrained with the settings of its open implementation (${p} parameters, mean of ${s} seeds). With its own rule (top ${g} predictions): recall ${r}, precision ${q}, F1 ${f} (range ${lo} to ${hi}).`,
  lim1: (u, n) => `If repeated sessions are counted once, the false alarm rate at the 0.3% limit becomes ${u}: the model knows common normal behaviour well and errs more on rare normal patterns. ${n} anomalous sessions are identical to a normal one, so no method that looks only at the event sequence can separate them.`,
  lim2: (a, b) => `The explanation was measured too. Among content alerts, reverting the difference with the largest share clears ${a} of them; reverting a random difference clears ${b}. The useful information is the difference from the nearest normal session, and ranking by share adds a limited amount.`,
  bound: 'guaranteed limit', axis: 'requested limit α (vertical: measured)', dot: (a, b) => `requested ${a}, measured ${b}`,
  only: (t, c, k) => `The line “${t}” appears ${c} times and in no other ${{ ip: 'source', pid: 'process', blk: 'block', time: 'time window' }[k]}.`,
  more: (t, c, m) => `The line “${t}” appears ${c} times; the typical value is ${m}.`,
  seenN: n => `was seen only ${n} times`, never: 'was never seen',
  ends: (a, n, s) => `The session ends with “${a}”. That event occurred ${n} times in training, and such an ending ${s}.`,
  starts: (b, s) => `The session starts with “${b}”. In training, such a start ${s}.`,
  unseen: a => `The event “${a}” was never seen in training.`,
  follows: (a, b, n, s) => `“${a}” is followed directly by “${b}”. The first event occurred ${n} times in training, and this order ${s}.`,
  missing: (e, n) => `“${e}” is missing; the nearest normal session has it ${n} times.`,
  extra: (e, v) => `“${e}” appears ${v} times; the nearest normal session does not have it.`,
  differs: (e, v, n) => `“${e}” appears ${v} times; ${n} times in the nearest normal session.`,
  rules: {
    brute: (n, u) => `Password guessing pattern: ${n} failed logins, ${u} different user names.`,
    breach: n => `A login succeeded after ${n} failed attempts. Review this source first.`,
    dns: () => 'The source name and address do not confirm each other (reverse DNS warning).',
    scan: (p, n) => `Scanning pattern: ${n} refused requests to ${p} different paths.`,
    inject: n => `${n} lines contain an injection or path traversal pattern.`
  }
};

/* Turkish for the fixed text of index.html; each key is the English text on the page. */
const page = {
  "HDFS test": "HDFS testi",
  "SSH attack": "SSH saldırısı",
  "Your log": "Kendi logun",
  "Anomalous sessions in log records": "Log kayıtlarında sapan oturumlar",
  "Loading the model…": "Model yükleniyor…",
  "Paste log lines or choose a file. Data never leaves the browser.": "Log satırlarını yapıştır ya da dosya seç. Veri tarayıcıdan çıkmaz.",
  "syslog, Apache/Nginx access log, sshd, HDFS or any log with ISO dates": "syslog, Apache/Nginx erişim logu, sshd, HDFS ya da ISO tarihli herhangi bir log",
  "Inspect": "İncele",
  "Choose file": "Dosya seç",
  "Group by": "Gruplama",
  "Automatic": "Otomatik",
  "IP address": "IP adresi",
  "Process": "Süreç",
  "HDFS block": "HDFS bloğu",
  "Time window": "Zaman aralığı",
  "Each column is a session, each cell an event. Yellow cells are the source of the anomaly.": "Her sütun bir oturum, her hücre bir olay. Sarı hücreler sapmanın kaynağı.",
  "Accepted false alarm rate": "Kabul edilen yanlış alarm oranı",
  "Sessions": "Oturumlar",
  "Most unusual first": "En olağandışı olan en üstte",
  "Copy explanation": "Açıklamayı kopyala",
  "Known attack patterns": "Bilinen saldırı örüntüleri",
  "A rule layer separate from the model. Codes link to MITRE ATT&CK techniques.": "Modelden bağımsız kural katmanı. Kodlar MITRE ATT&CK tekniklerine bağlıdır.",
  "Events behind the score": "Skoru oluşturan olaylar",
  "Session flow": "Oturumun akışı",
  "The bar shows how surprising a step is compared with normal data. Yellow rows cross the alert limit.": "Çubuk, o adımın normal veriye göre ne kadar şaşırtıcı olduğunu gösterir. Sarı satırlar alarm sınırını aşar.",
  "Raw lines": "Ham satırlar",
  "Lines of the template that adds most to the score are marked": "En çok katkı veren şablonun satırları işaretlidir",
  "Tested on half a million sessions": "Yarım milyon oturumluk testte sınandı",
  "Comparison with the same calibration": "Aynı kalibrasyonla karşılaştırma",
  "False alarm limit": "Yanlış alarm sınırı",
  "Method": "Yöntem",
  "Recall": "Yakalama",
  "Precision": "Kesinlik",
  "Isolation Forest is trained on normal data only, so it cannot react to event types it never saw. The best of three settings on the test set is shown.": "Isolation Forest yalnız normal veriyle eğitildiği için hiç görmediği olay türlerine tepki veremez. Üç ayarından testte en iyi sonucu vereni gösterilir.",
  "The false alarm guarantee holds": "Yanlış alarm güvencesi tutuyor",
  "Mean of 200 random trials, each with 1,000 calibration sessions. Points should not rise above the line.": "200 rastgele denemenin ortalaması, her biri 1.000 kalibrasyon oturumuyla. Noktalar çizginin üstüne çıkmamalı.",
  "Requested and measured false alarm rate": "İstenen ve ölçülen yanlış alarm oranı",
  "The mathematics behind it": "Arkasındaki matematik",
  "A session becomes a vector": "Oturum bir vektöre dönüşür",
  "Occurrences of each event type are counted, then scaled by the mean and deviation of normal data.": "Her olay türünün kaç kez geçtiği sayılır ve normal verinin ortalaması ile sapmasına göre ölçeklenir.",
  "Normal behaviour is a subspace": "Normal davranış bir altuzaydır",
  "The eigenvectors of the covariance matrix show how events rise and fall together. The first": "Kovaryans matrisinin özvektörleri, olayların birlikte artıp azalma biçimini verir. Varyansın yüzde 95'ini taşıyan ilk",
  "directions, which carry 95 percent of the variance, form the normal subspace. The part that falls outside it is the anomaly.": "yön normal altuzayı kurar. Altuzayın dışına düşen parça olağandışılıktır.",
  "The explanation is the score itself": "Açıklama, skorun kendisidir",
  "The score is a sum over events, so the share of each event is exact and no extra model is needed. The difference from the nearest normal pattern tells what change would make the session normal.": "Skor olaylara göre bir toplam olduğundan her olayın payı kesin olarak bellidir. Ek bir tahmin modeli gerekmez. En yakın normal kalıpla fark da oturumu normal yapacak değişikliği söyler.",
  "Order is tracked with a Markov chain": "Sıralama Markov zinciriyle izlenir",
  "Events can arrive in the wrong order even when their counts are normal. The most surprising transition gives the second score.": "Sayılar normal olsa bile olaylar yanlış sırada gelebilir. Oturumun en şaşırtıcı geçişi ikinci skoru verir.",
  "The score becomes a guaranteed probability": "Skor, güvenceli bir olasılığa çevrilir",
  "The conformal p-value compares the score with normal sessions not used in training. If a new session comes from the same source, the false alarm rate does not exceed α on average, whatever the distribution.": "Konformal p-değeri, skoru modelin eğitimde görmediği normal oturumlarla karşılaştırır. Yeni oturum onlarla aynı kaynaktan geliyorsa, dağılım ne olursa olsun yanlış alarm oranı ortalamada α'yı aşmaz.",
  "Unlabelled logs are ranked": "Etiketsiz logda sıralama yapılır",
  "The SSH example and uploaded logs have no training data. Each source is compared with the others using robust statistics. The result is a review order, and the guarantee above does not apply.": "SSH örneğinde ve yüklenen loglarda eğitim verisi yoktur. Her kaynak diğerleriyle dayanıklı istatistikle karşılaştırılır. Sonuç bir öncelik sırasıdır ve yukarıdaki güvence burada geçerli değildir.",
  "Limits": "Sınırları",
  "The guarantee relies on new data resembling the calibration data. Recalibration is needed after system updates or when behaviour drifts.": "Güvence, yeni verinin kalibrasyon verisine benzemesine dayanır. Sistem güncellenir ya da davranış kayarsa yeniden kalibrasyon gerekir.",
  "Data and sources": "Veri ve kaynaklar",
  "(Zhu et al., ISSRE 2023): HDFS and OpenSSH records. HDFS event sequences from the": "(Zhu ve ark., ISSRE 2023): HDFS ve OpenSSH kayıtları. HDFS olay dizileri",
  "DeepLog implementation": "DeepLog uygulamasından",
  ". Labels from Xu et al., SOSP 2009. Template extraction follows the Drain approach (He et al., ICWS 2017).": ". Etiketler Xu ve ark., SOSP 2009. Şablon çıkarma, Drain yaklaşımını izler (He ve ark., ICWS 2017)."
};

const short = t => { t = t.replace(/^[\w./()-]+(\[<\*>\])?: /, ''); t = t.replace(/<(\*|IP)>/g, '…').replace(/(… ?){2,}/g, '… '); return t.length > 90 ? t.slice(0, 88) + '…' : t; };
const eventName = (e, model, X) => e ? X.events[e] || model.name[e] : X.boundary;

/* Puts into sentences why a session or source stands out. */
function reasons(s, r, X, model, a) {
  const nf = v => v.toLocaleString(X.locale), ev = e => eventName(e, model, X);
  if (r.mode === 'self') return s.parts.filter(p => p.v > 0).slice(0, 3).map(p =>
    p.df === 1 ? X.only(short(r.tpl[p.t]), nf(p.c), r.key) : X.more(short(r.tpl[p.t]), nf(p.c), nf(p.med)));
  const out = [], x = s.r.x, near = model.nearest(x); a = Math.max(a, s.r.p);
  if (2 * s.r.p2 <= a || s.r.p2 <= s.r.p1) {
    const w = s.r.steps.reduce((p, q) => q.s > p.s ? q : p), seen = w.n ? X.seenN(nf(w.n)) : X.never;
    if (w.b === 0) out.push(X.ends(ev(w.a), nf(w.from), seen));
    else if (w.a === 0) out.push(X.starts(ev(w.b), seen));
    else if (!w.from) out.push(X.unseen(ev(w.a)));
    else out.push(X.follows(ev(w.a), ev(w.b), nf(w.from), seen));
  }
  if (2 * s.r.p1 <= a || s.r.p1 <= s.r.p2) {
    x.map((v, j) => ({ e: ev(j + 1), v, n: near[j], c: s.r.contrib[j] })).filter(o => o.v !== o.n).sort((p, q) => q.c - p.c).slice(0, 3).forEach(o =>
      out.push(o.v === 0 ? X.missing(o.e, o.n) : o.n === 0 ? X.extra(o.e, o.v) : X.differs(o.e, o.v, o.n)));
  }
  return out;
}

const api = { tr, en, page, short, eventName, reasons };
if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.StraylogText = api;
})(typeof self !== 'undefined' ? self : this);
