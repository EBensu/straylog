# Straylog

[![test](https://github.com/EBensu/straylog/actions/workflows/test.yml/badge.svg)](https://github.com/EBensu/straylog/actions/workflows/test.yml)

Finds unusual behaviour in logs and explains why, in the browser or on the command line.

**[Live demo](https://ebensu.github.io/straylog/?lang=en)** · [Türkçe](README.tr.md)

![Screenshot](docs/screenshot.png)

- **Explainable.** Each alert's reason comes straight from the score: which event is extra, which is missing, which order was never seen.
- **Bounded false alarms.** The user picks the false alarm rate and conformal calibration keeps to it on average.
- **Private.** Logs are processed in the browser. The page's Content Security Policy blocks requests to any other server.
- **Security aware.** Patterns in SSH and web logs are mapped to MITRE ATT&CK techniques.

## Results

HDFS benchmark, false alarm limit 0.3%. Trained on 4,855 normal sessions, calibrated on 50,000, tested on 503,366 normal and 16,838 anomalous sessions.

| Method | Recall | Precision | F1 | AUC |
|---|--:|--:|--:|--:|
| **Straylog (content + order)** | 94.4% | 95.5% | **0.950** | 0.9993 |
| DeepLog (LSTM), same calibration | 97.0% | 91.2% | 0.940 | 0.9994 |
| DeepLog (LSTM), its own top-9 rule | 92.8% | 95.4% | 0.941 | |
| Content only (PCA residual) | 84.1% | 97.6% | 0.903 | 0.9842 |
| Count of unseen transitions | 77.8% | 94.8% | 0.854 | 0.8884 |
| Order only (Markov) | 78.4% | 89.1% | 0.834 | 0.9986 |
| Session length only | 5.5% | 39.5% | 0.097 | 0.8442 |
| Isolation Forest | 1.3% | 22.6% | 0.025 | 0.7046 |

Straylog's measured false alarm rate is 0.15%. On this dataset it performs on a par with DeepLog; the gap is too small to call a win. It fits in about 0.02 seconds on two CPU cores, against about 140 seconds for the LSTM, and gives a reason for each alert. DeepLog was retrained here with the settings of its [open implementation](https://github.com/wuyifan18/DeepLog); figures are means over 3 seeds. For Isolation Forest, the setting with the best test AUC out of three is shown.

## Command line

Same engine, no dependencies, Node 20 or later.

```console
$ npx github:EBensu/straylog /var/log/auth.log --top 1
4 of 30 sources stand out from the rest

183.62.140.253  886 events, score 1,462.69
  ! Password guessing pattern: 286 failed logins, 10 different user names. [T1110]
  - The line “Received disconnect from …: …: … ” appears 285 times; the typical value is 0.
```

`--json` prints machine-readable output. `--strict` exits with 1 when a known attack pattern is found, for use in cron or CI. The output above comes from the bundled OpenSSH sample.

## Method

1. **Content.** Event counts are standardised and projected onto a PCA subspace holding 95% of the variance. The score is the squared length of what is left: `SPE = ||(I - PPᵀ)z||²`.
2. **Order.** The largest `-log P(b|a)` under a first-order Markov chain.
3. **Decision.** Conformal p-values on held-out normal data, combined with Bonferroni. Under exchangeability, `P(p ≤ α) ≤ α`.
4. **Explanation.** `SPE` is a sum over events, so each share is exact. The difference from the nearest normal pattern gives a counterfactual.
5. **Unlabelled logs.** Drain-style templates and a median/MAD score rank the sources. There is no probability guarantee here.

## Run it

```bash
python -m http.server -d docs      # app at http://localhost:8000
pip install -r requirements.txt
python scripts/train.py            # downloads data, rebuilds the model and results
pytest -q && node --test tests/engine.test.js

pip install torch                  # optional: the DeepLog comparison, about 10 minutes on CPU
python scripts/deeplog.py
```

| Folder | Contents |
|---|---|
| `straylog/` | Python model, parser, data download |
| `scripts/` | Training, comparisons, guarantee and explanation experiments |
| `docs/` | Web app: `engine.js` scoring, `text.js` Turkish and English text, `app.js` interface |
| `bin/` | Command-line tool |
| `tests/` | Mathematical properties, Python/JavaScript parity, attack rules |

## Limits

- Results come from one labelled dataset. HDFS sessions are short and regular, which suits simple models.
- Counting each distinct session once, the false alarm rate at the 0.3% limit is 4.0%: rare normal patterns are misjudged more often.
- 24 anomalous sessions are identical to a normal one and cannot be told apart from event sequences.
- Reverting the top-ranked difference clears 55% of content alerts, against 47% for a random one, so the ranking adds a limited amount.
- Recalibration is needed when behaviour drifts.

## Data and licence

[Loghub](https://github.com/logpai/loghub) (Zhu et al., ISSRE 2023), [DeepLog implementation](https://github.com/wuyifan18/DeepLog) (HDFS event sequences; method by Du et al., CCS 2017), labels from Xu et al., SOSP 2009. The code is under the MIT licence. The data is not: it has its own terms, and Loghub is offered for research or academic work. See [DATA_LICENSE](DATA_LICENSE). KaTeX (MIT) and Hanken Grotesk (OFL) are bundled in `docs/vendor`.
