# Straylog

Log kayıtlarında olağandışı davranışı bulan ve nedenini açıklayan araç. Tarayıcıda ve komut satırında çalışır.

**[Canlı demo](https://ebensu.github.io/straylog/?lang=tr)** · [English](README.md)

![Ekran görüntüsü](docs/screenshot-tr.png)

- Tamamen tarayıcıda çalışır. Yüklenen log cihazdan çıkmaz; sayfanın güvenlik politikası (CSP) başka sunucuya istek gönderilmesini engeller.
- Her alarmın gerekçesi doğrudan skordan türetilir: hangi olay fazla, hangisi eksik, hangi sıralama hiç görülmemiş.
- Yanlış alarm oranı kullanıcı tarafından seçilir ve konformal kalibrasyonla sınırlanır.
- SSH ve web loglarında bilinen saldırı örüntülerini MITRE ATT&CK teknikleriyle eşler.

## Sonuçlar

HDFS veri seti, yanlış alarm sınırı %0,3. Eğitim 4855 normal oturum, kalibrasyon 50000, test 503366 normal ve 16838 anormal oturum.

| Yöntem | Yakalama | Kesinlik | F1 | AUC |
|---|--:|--:|--:|--:|
| Straylog (içerik + sıra) | %94,4 | %95,5 | 0,950 | 0,9993 |
| DeepLog (LSTM), aynı kalibrasyon | %97,0 | %91,2 | 0,940 | 0,9994 |
| DeepLog (LSTM), kendi kuralı (ilk 9 tahmin) | %92,8 | %95,4 | 0,941 | |
| Yalnız içerik (PCA artığı) | %84,1 | %97,6 | 0,903 | 0,9842 |
| Yalnız sıra (Markov) | %78,4 | %89,1 | 0,834 | 0,9986 |
| Isolation Forest | %1,3 | %22,6 | 0,025 | 0,7046 |
| Görülmemiş geçiş sayısı | %77,8 | %94,8 | 0,854 | 0,8884 |
| Yalnız oturum uzunluğu | %5,5 | %39,5 | 0,097 | 0,8442 |

Straylog'un ölçülen yanlış alarm oranı %0,15. Bu veride DeepLog ile başa baştır; fark, üstünlük sayılmayacak kadar küçüktür. Buna karşılık iki işlemci çekirdeğinde yaklaşık 0,02 saniyede eğitilir (LSTM yaklaşık 140 saniye) ve her alarmın gerekçesini verir. DeepLog, [açık uygulamasındaki](https://github.com/wuyifan18/DeepLog) ayarlarla burada yeniden eğitilmiştir; değerler 3 tohumun ortalamasıdır. Isolation Forest için üç ayardan testte en iyi AUC vereni raporlanmıştır.

## Komut satırı

Aynı motor, bağımlılık yok, Node 20 ve üstü.

```bash
npx github:EBensu/straylog /var/log/auth.log --top 5 --lang tr
```

`--json` makinece okunur çıktı verir. `--strict`, bilinen bir saldırı örüntüsü bulunduğunda 1 ile çıkar; cron ya da CI içinde kullanılabilir.

## Yöntem

1. **İçerik.** Olay sayımları standartlaştırılır, varyansın %95'ini taşıyan özvektörlerle normal altuzay kurulur. Skor, altuzayın dışındaki parçanın kare uzunluğudur: `SPE = ||(I - PPᵀ)z||²`.
2. **Sıra.** Birinci derece Markov zincirinde en az beklenen geçişin `-log P(b|a)` değeri.
3. **Karar.** Ayrılmış normal veriyle konformal p-değeri, iki kanal için Bonferroni birleşimi. Değiş tokuş edilebilirlik altında `P(p ≤ α) ≤ α`.
4. **Açıklama.** `SPE` olaylara göre toplam olduğundan paylar kesindir. En yakın normal kalıpla fark karşıolgusal açıklamayı verir.
5. **Etiketsiz log.** Drain yaklaşımıyla şablon çıkarılır, kaynaklar medyan ve MAD tabanlı skorla sıralanır. Burada olasılık güvencesi yoktur.

## Çalıştırma

```bash
python -m http.server -d docs      # uygulama: http://localhost:8000
pip install -r requirements.txt
python scripts/train.py            # veriyi indirir, modeli ve sonuçları yeniden üretir
pytest -q && node --test tests/engine.test.js

pip install torch                  # isteğe bağlı: DeepLog karşılaştırması, işlemcide yaklaşık 10 dakika
python scripts/deeplog.py
```

## Klasörler

| Klasör | İçerik |
|---|---|
| `straylog/` | Python modeli, ayrıştırıcı, veri indirme |
| `scripts/` | Eğitim, karşılaştırma, güvence ve açıklama deneyleri |
| `docs/` | Web uygulaması; `engine.js` skorlama, `text.js` Türkçe ve İngilizce metinler, `app.js` arayüz |
| `bin/` | Komut satırı aracı |
| `tests/` | Matematiksel özellikler, Python ile JavaScript eşdeğerliği, saldırı kuralları |

## Sınırlar

- Sonuçlar tek bir etiketli veri setine aittir. HDFS oturumları kısa ve düzenlidir; bu, basit modellerin işine gelir.
- Tekrar eden oturumlar bir kez sayıldığında %0,3 sınırında yanlış alarm %4,0 olur. Nadir normal kalıplarda yanılma daha sıktır.
- 24 anormal oturum, normal bir oturumla birebir aynıdır ve olay dizisinden ayırt edilemez.
- İçerik alarmlarında en yüksek paylı farkı normale çekmek alarmların %55 kadarını, rastgele bir farkı çekmek %47 kadarını söndürür. Pay sıralamasının ek katkısı sınırlıdır.
- Davranış kayarsa yeniden kalibrasyon gerekir.

## Veri

[Loghub](https://github.com/logpai/loghub) (Zhu ve ark., ISSRE 2023), [DeepLog uygulaması](https://github.com/wuyifan18/DeepLog) (HDFS olay dizileri; yöntem Du ve ark., CCS 2017), etiketler Xu ve ark., SOSP 2009. Kod MIT lisanslıdır. Veri bu lisansa girmez, kendi koşulları vardır; Loghub araştırma ve akademik çalışma için sunulur. Ayrıntı: [DATA_LICENSE](DATA_LICENSE). KaTeX (MIT) ve Hanken Grotesk (OFL) `docs/vendor` içindedir.
