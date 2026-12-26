"""Straylog model: PCA residual + Markov chain + conformal p-value.

A session is a sequence of event numbers.

  Content channel  Event counts are standardised and projected onto the normal
                   subspace. The score is the squared length of the part left
                   outside it (SPE).
  Order channel    Surprise of the least expected transition under a first-order
                   Markov chain, max -log P(b | a).
  Decision         A conformal p-value per channel from held-out normal data;
                   the two are combined with Bonferroni.
"""
import numpy as np

from .events import N_EVENTS

TOL = 1e-3  # tolerance for floating-point differences between Python and JavaScript


def counts(seqs):
    return np.array([np.bincount(s, minlength=N_EVENTS)[1:] for s in seqs], float)


def transitions(seq):
    seq = tuple(seq)
    return list(zip((0,) + seq, seq + (0,)))


def weighted_unique(seqs):
    c = {}
    for s in seqs:
        c[s] = c.get(s, 0) + 1
    return list(c), np.array(list(c.values()))


class StraylogModel:
    def __init__(self, variance=0.95, smoothing=0.1, sd_floor=0.05):
        self.variance, self.smoothing, self.sd_floor = variance, smoothing, sd_floor

    def fit(self, normal):
        u, w = weighted_unique(normal)
        X, n = counts(u), w.sum()
        self.mu = w @ X / n
        self.sd = np.sqrt(w @ (X - self.mu) ** 2 / n + self.sd_floor ** 2)
        Z = (X - self.mu) / self.sd
        lam, E = np.linalg.eigh((Z * w[:, None]).T @ Z / n)
        lam, E = np.clip(lam[::-1], 0, None), E[:, ::-1]
        # The number of components comes from explained variance, never from labels.
        self.k = int(np.searchsorted(np.cumsum(lam) / lam.sum(), self.variance) + 1)
        self.eigenvalues = lam
        self.R = np.eye(len(self.mu)) - E[:, :self.k] @ E[:, :self.k].T
        T = np.zeros((N_EVENTS, N_EVENTS))
        for s, c in zip(u, w):
            for a, b in transitions(s):
                T[a, b] += c
        self.T, a = T, self.smoothing
        self.nll = -np.log((T + a) / (T.sum(1, keepdims=True) + a * N_EVENTS))
        # Normal count patterns for the counterfactual explanation
        P, inv = np.unique(X, axis=0, return_inverse=True)
        pw = np.bincount(np.ravel(inv), weights=w)
        o = np.argsort(-pw, kind="stable")
        self.prototypes, self.proto_w = P[o], pw[o]
        return self

    # --- scores
    def residual(self, X):
        return (X - self.mu) / self.sd @ self.R

    def spe(self, seqs):
        return (self.residual(counts(seqs)) ** 2).sum(1)

    def surprise(self, seqs):
        return np.array([max(self.nll[a, b] for a, b in transitions(s)) for s in seqs])

    # --- conformal calibration
    @staticmethod
    def _table(score, w):
        v, inv = np.unique(np.round(score, 4), return_inverse=True)
        c = np.bincount(inv, weights=w)
        return v, np.append(np.cumsum(c[::-1])[::-1], 0).astype(int)

    @staticmethod
    def _pvalue(table, score):
        v, ge = table
        return (1 + ge[np.searchsorted(v, score - TOL)]) / (1 + ge[0])

    def calibrate(self, normal):
        """`normal` must hold normal sessions that were not used in training."""
        u, w = weighted_unique(normal)
        self.cal_spe = self._table(self.spe(u), w)
        self.cal_sur = self._table(self.surprise(u), w)
        return self

    def pvalues(self, seqs):
        """(combined p, content p, order p)"""
        p1 = self._pvalue(self.cal_spe, self.spe(seqs))
        p2 = self._pvalue(self.cal_sur, self.surprise(seqs))
        return np.minimum(1, 2 * np.minimum(p1, p2)), p1, p2

    # --- explanation
    def nearest_normal(self, x):
        d = np.abs(self.prototypes - x).sum(1)
        return self.prototypes[int(np.argmin(d))]  # ties go to the most frequent pattern

    def explain(self, seq):
        x = counts([seq])[0]
        near = self.nearest_normal(x)
        tr = [(a, b, float(self.nll[a, b])) for a, b in transitions(seq)]
        return {
            "contributions": self.residual(x[None])[0] ** 2,  # sums exactly to SPE
            "nearest": near,
            "difference": x - near,
            "transitions": tr,
        }

    def to_dict(self):
        r = lambda a, d=6: np.round(a, d).tolist()
        return {
            "k": self.k, "mu": r(self.mu), "sd": r(self.sd), "R": r(self.R, 8),
            "nll": r(self.nll), "T": self.T.astype(int).tolist(),
            "eigenvalues": r(self.eigenvalues, 4),
            "prototypes": self.prototypes.astype(int).tolist(),
            "cal_spe": [r(self.cal_spe[0], 4), self.cal_spe[1].tolist()],
            "cal_sur": [r(self.cal_sur[0], 4), self.cal_sur[1].tolist()],
        }
