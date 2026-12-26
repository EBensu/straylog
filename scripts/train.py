"""Train and evaluate the model, then write the results to docs/data.

    python scripts/train.py
"""
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from straylog import StraylogModel, HDFS_EVENTS, data, parse_hdfs  # noqa: E402
from straylog.model import counts, transitions, weighted_unique  # noqa: E402

SEED, N_CAL = 0, 50_000
ALPHAS = [0.001, 0.003, 0.01]
OUT = ROOT / "docs" / "data"
rng = np.random.default_rng(SEED)

data.fetch()
train = data.sequences("hdfs_train")
normal = data.sequences("hdfs_test_normal")
abnormal = data.sequences("hdfs_test_abnormal")
perm = rng.permutation(len(normal))
cal = [normal[i] for i in perm[:N_CAL]]
test = [normal[i] for i in perm[N_CAL:]]

m = StraylogModel().fit(train).calibrate(cal)
uc, wc = weighted_unique(cal)
ut, wt = weighted_unique(test)
ua, wa = weighted_unique(abnormal)
print("k =", m.k, "| train", len(train), "calibration", len(cal), "test", len(test), "+", len(abnormal))


def metrics(pt, pa, st=None, sa=None):
    st, sa = (-pt, -pa) if st is None else (st, sa)
    y = np.r_[np.zeros(len(ut)), np.ones(len(ua))]
    s, w = np.r_[st, sa], np.r_[wt, wa]
    out = {"auc": roc_auc_score(y, s, sample_weight=w), "ap": average_precision_score(y, s, sample_weight=w), "at": {}}
    for a in ALPHAS:
        ft, fa = pt <= a, pa <= a
        tp, fp = int(wa[fa].sum()), int(wt[ft].sum())
        P, R = tp / (tp + fp), tp / wa.sum()
        out["at"][str(a)] = {"tp": tp, "fp": fp, "precision": P, "recall": R, "f1": 2 * P * R / (P + R),
                             "fpr": fp / wt.sum(), "unique_recall": float(fa.mean()), "unique_fpr": float(ft.mean())}
    return out


res = {}
(pt, pt1, pt2), (pa, pa1, pa2) = m.pvalues(ut), m.pvalues(ua)
res["Straylog (content + order)"] = metrics(pt, pa)
res["Content only (PCA residual)"] = metrics(pt1, pa1, m.spe(ut), m.spe(ua))
res["Order only (Markov)"] = metrics(pt2, pa2, m.surprise(ut), m.surprise(ua))


def baseline(name, score):
    """Baselines are thresholded with the same calibration set."""
    tab = m._table(score(uc), wc)
    p = lambda s: (1 + tab[1][np.searchsorted(tab[0], np.round(s, 4))]) / (1 + tab[1][0])
    st, sa = score(ut), score(ua)
    res[name] = metrics(p(st), p(sa), st, sa)


# Best case for Isolation Forest: the sample size with the best test AUC, up to the full training set
best = None
for ms in (256, 1024, len(train)):
    iso = IsolationForest(n_estimators=200, max_samples=ms, random_state=SEED).fit(counts(train))
    baseline("Isolation Forest", lambda u: -iso.score_samples(counts(u)))
    if best is None or res["Isolation Forest"]["auc"] > best["auc"]:
        best = res["Isolation Forest"]
res["Isolation Forest"] = best
baseline("Count of unseen transitions", lambda u: np.array([sum(m.T[a, b] == 0 for a, b in transitions(s)) for s in u], float))
med = np.median([len(s) for s in train])
baseline("Session length only", lambda u: np.abs(np.array([len(s) for s in u], float) - med))
for n, r in res.items():
    print(f"{n:28s} AUC {r['auc']:.4f} AP {r['ap']:.4f}", {a: {k: round(float(v), 4) for k, v in x.items()} for a, x in r["at"].items()})

# Conformal guarantee: mean false alarm rate over 200 random calibrations of only 1,000 sessions
allu, inv = {}, []
for s in normal:
    inv.append(allu.setdefault(s, len(allu)))
inv, keys = np.array(inv), list(allu)
s1, s2 = m.spe(keys)[inv], m.surprise(keys)[inv]
grid = [0.002, 0.005, 0.01, 0.02, 0.05, 0.1]
acc = []
for _ in range(200):
    i = rng.choice(len(inv), 6000, replace=False)
    c, t = i[:1000], i[1000:]
    pv = lambda s: (1 + 1000 - np.searchsorted(np.sort(s[c]), s[t] - 1e-9)) / 1001
    p = 2 * np.minimum(pv(s1), pv(s2))
    acc.append([(p <= a).mean() for a in grid])
acc = np.array(acc)
conf = [{"alpha": a, "fpr": float(acc[:, j].mean()), "se": float(acc[:, j].std() / np.sqrt(200))} for j, a in enumerate(grid)]
print("conformal", conf)

# Faithfulness: does the alert clear when the top-ranked event is reset to its count in the nearest normal session?
A = 0.003
fix = {"ranked": np.zeros(4), "random": np.zeros(4)}
tot, ndiff = 0, []
for s, w, p in zip(ua, wa, pa1):
    if p > A:
        continue
    tot += w
    x0 = counts([s])[0]
    near = m.nearest_normal(x0)
    ndiff += [int((x0 != near).sum())] * int(w)
    for how in fix:
        x = x0.copy()
        for step in range(4):
            d = np.flatnonzero(x != near)
            if len(d):
                c = m.residual(x[None])[0] ** 2
                j = d[np.argmax(c[d])] if how == "ranked" else rng.choice(d)
                x[j] = near[j]
            sp = (m.residual(x[None]) ** 2).sum(1)
            if m._pvalue(m.cal_spe, sp)[0] > A:
                fix[how][step:] += w
                break
faith = {k: (v / tot).round(4).tolist() for k, v in fix.items()}
print("faithfulness", faith, "sessions", int(tot), "median difference", np.median(ndiff))

seen = set(normal) | set(train)
twins = [w for s, w in zip(ua, wa) if s in seen]
summary = {
    "n_train": len(train), "n_cal": len(cal), "n_test_normal": len(test), "n_test_abnormal": len(abnormal),
    "k": m.k, "methods": res, "conformal": conf, "faithfulness": faith, "faith_n": int(tot), "faith_median_diff": float(np.median(ndiff)),
    "twins": int(sum(twins)), "unique_normal": len(ut), "unique_abnormal": len(ua),
}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "results.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
d = m.to_dict()
d["events"] = [{"id": i, "re": p, "name": t} for i, p, t in HDFS_EVENTS]
(OUT / "model.json").write_text(json.dumps(d, ensure_ascii=False, separators=(",", ":")))

# Live sample: 240 normal and 40 anomalous sessions drawn at random from the test set
demo = [{"y": 0, "seq": test[i]} for i in rng.choice(len(test), 240, replace=False)]
demo += [{"y": 1, "seq": abnormal[i]} for i in rng.choice(len(abnormal), 40, replace=False)]
demo = [demo[i] for i in rng.permutation(len(demo))]
(OUT / "hdfs_sample.json").write_text(json.dumps(demo, separators=(",", ":")))
(OUT / "openssh_2k.txt").write_text((data.DATA / "ssh.log").read_text(errors="replace"))

# Parser check: the first 100,000 raw lines against the published event numbers
pairs = [(parse_hdfs(l), e) for r in data.raw_sessions().values() for l, e in r]
print("parsed", sum(a == b for a, b in pairs), "/", len(pairs))

# Reference for the Python/JavaScript parity test
ref = [ut[i] for i in rng.choice(len(ut), 150, replace=False)] + [ua[i] for i in rng.choice(len(ua), 150, replace=False)]
p, p1, p2 = m.pvalues(ref)
(ROOT / "tests" / "parity.json").write_text(json.dumps(
    [{"seq": s, "p": a, "p1": b, "p2": c, "spe": e, "sur": g} for s, a, b, c, e, g in
     zip(ref, p.tolist(), p1.tolist(), p2.tolist(), m.spe(ref).tolist(), m.surprise(ref).tolist())]))
