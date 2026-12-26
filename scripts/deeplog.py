"""Comparison with DeepLog (Du et al., CCS 2017). Results go to docs/data/deeplog.json.

    pip install torch
    python scripts/deeplog.py

Architecture and settings match the open implementation (github.com/wuyifan18/DeepLog):
window 10, 2 layers, 64 hidden units, 300 epochs, Adam. The train, calibration and test
split is the same as in train.py. Two decision rules are measured:

  original   alert when the real event is not among the top g predictions (g = 9)
  conformal  score = max -log P(event | window), with the same calibration set as Straylog
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import roc_auc_score
from torch import nn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from straylog import StraylogModel, data  # noqa: E402
from straylog.model import weighted_unique  # noqa: E402

W, CLASSES, EPOCHS, BATCH, G = 10, 28, 300, 2048, 9
ALPHAS = [0.001, 0.003, 0.01]
SEEDS = (0, 1, 2)
N_CAL = 50_000
WORST = 1e3  # unpredictable: an unknown event, or a session too short to fill a window


class DeepLog(nn.Module):
    def __init__(self):
        super().__init__()
        self.lstm = nn.LSTM(1, 64, 2, batch_first=True)
        self.fc = nn.Linear(64, CLASSES)

    def forward(self, x):
        return self.fc(self.lstm(x)[0][:, -1])


def windows(seqs):
    """As in the open implementation: events start at 0 and short sessions are padded with -1."""
    X, y, owner = [], [], []
    for k, s in enumerate(seqs):
        s = [e - 1 for e in s] + [-1] * (W + 1 - len(s))
        for i in range(len(s) - W):
            X.append(s[i:i + W]); y.append(s[i + W]); owner.append(k)
    return np.array(X, np.float32), np.array(y), np.array(owner)


def train(seqs, seed):
    torch.manual_seed(seed)
    X, y, _ = windows([s for s in seqs if len(s) > W])
    # Repeated (window, event) pairs in a batch are computed once and weighted: same gradient, far less work.
    U, code = np.unique(np.c_[X, y], axis=0, return_inverse=True)
    code = torch.from_numpy(np.ravel(code)); X, y = torch.from_numpy(U[:, :W])[..., None].float(), torch.from_numpy(U[:, W]).long()
    net = DeepLog(); opt = torch.optim.Adam(net.parameters()); loss = nn.CrossEntropyLoss(reduction="none")
    for ep in range(EPOCHS):
        tot = 0.0
        for b in torch.randperm(len(code)).split(BATCH):
            u, c = code[b].unique(return_counts=True)
            opt.zero_grad(); l = (loss(net(X[u]), y[u]) * c).sum() / len(b); l.backward(); opt.step()
            tot += l.item() * len(b)
        if (ep + 1) % 50 == 0:
            print(f"  seed {seed} epoch {ep + 1} loss {tot / len(code):.4f}", flush=True)
    return net


@torch.no_grad()
def score(net, seqs):
    """Per session: (worst rank, largest -log P)."""
    X, y, owner = windows(seqs)
    U, inv = np.unique(X, axis=0, return_inverse=True)
    lp = torch.cat([net(b[..., None]).log_softmax(1) for b in torch.from_numpy(U).split(20000)]).numpy()[np.ravel(inv)]
    ok = (y >= 0) & (y < CLASSES)
    own = np.where(ok, lp[np.arange(len(y)), np.where(ok, y, 0)], -WORST)
    rank = np.where(ok, (lp > own[:, None]).sum(1), CLASSES)
    r, n = np.zeros(len(seqs)), np.zeros(len(seqs))
    np.maximum.at(r, owner, rank); np.maximum.at(n, owner, -own)
    return r, n


def stats(ft, fa, wt, wa):
    tp, fp = int(wa[fa].sum()), int(wt[ft].sum())
    P, R = tp / max(tp + fp, 1), tp / wa.sum()
    return {"precision": P, "recall": R, "f1": 2 * P * R / max(P + R, 1e-12), "fpr": fp / wt.sum()}


def mean(rows):
    return {k: float(np.mean([r[k] for r in rows])) for k in rows[0]} | {"f1_min": min(r["f1"] for r in rows), "f1_max": max(r["f1"] for r in rows)}


if __name__ == "__main__":
    data.fetch()
    tr, normal, ab = (data.sequences(n) for n in ("hdfs_train", "hdfs_test_normal", "hdfs_test_abnormal"))
    perm = np.random.default_rng(0).permutation(len(normal))  # same split as train.py
    uc, wc = weighted_unique([normal[i] for i in perm[:N_CAL]])
    ut, wt = weighted_unique([normal[i] for i in perm[N_CAL:]])
    ua, wa = weighted_unique(ab)
    orig, conf, auc, secs = [], {a: [] for a in ALPHAS}, [], []
    for seed in SEEDS:
        t0 = time.time(); net = train(tr, seed); secs.append(time.time() - t0)
        (_, nc), (rt, nt), (ra, na) = score(net, uc), score(net, ut), score(net, ua)
        orig.append(stats(rt >= G, ra >= G, wt, wa))
        tab = StraylogModel._table(nc, wc)
        pt, pa = StraylogModel._pvalue(tab, nt), StraylogModel._pvalue(tab, na)
        for a in ALPHAS:
            conf[a].append(stats(pt <= a, pa <= a, wt, wa))
        auc.append(roc_auc_score(np.r_[np.zeros(len(ut)), np.ones(len(ua))], np.r_[nt, na], sample_weight=np.r_[wt, wa]))
        print(seed, "original", orig[-1], "\n  conformal", conf[0.003][-1], "auc", auc[-1], f"{secs[-1]:.0f} s", flush=True)
    out = {"seeds": len(SEEDS), "g": G, "params": sum(p.numel() for p in net.parameters()), "train_seconds": float(np.mean(secs)),
           "auc": float(np.mean(auc)), "original": mean(orig), "at": {str(a): mean(conf[a]) for a in ALPHAS}}
    (ROOT / "docs" / "data" / "deeplog.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
