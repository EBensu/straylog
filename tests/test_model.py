import numpy as np

from straylog import StraylogModel, parse_hdfs
from straylog.model import counts

rng = np.random.default_rng(1)


def session():
    s = [22, 5, 5, 5] + [11, 9] * 3 + [26] * 3
    return tuple(s + [2] * int(rng.integers(0, 3)))


def fitted():
    return StraylogModel().fit([session() for _ in range(500)]).calibrate([session() for _ in range(2000)])


def test_contributions_sum_to_score():
    m, s = fitted(), (22, 5, 5, 20)
    assert np.isclose(m.explain(s)["contributions"].sum(), m.spe([s])[0])


def test_projection_is_idempotent():
    m = fitted()
    assert np.allclose(m.R @ m.R, m.R) and np.allclose(m.R, m.R.T)


def test_false_alarm_rate_is_bounded():
    p, _, _ = fitted().pvalues([session() for _ in range(5000)])
    for a in (0.01, 0.05, 0.1):
        assert (p <= a).mean() <= a + 0.02


def test_anomaly_is_found_and_explained():
    m, s = fitted(), session() + (20,)
    assert m.pvalues([s])[0][0] < 0.01
    assert np.argmax(m.explain(s)["contributions"]) == 19
    assert (counts([s])[0] - m.nearest_normal(counts([s])[0]))[19] == 1


def test_parser():
    assert parse_hdfs("x INFO dfs.DataNode: Received block blk_1 of size 67108864 from /10.0.0.1") == 9
    assert parse_hdfs("x INFO dfs.DataNode: Received block blk_1 src: /a dest: /b of size 5") == 6
    assert parse_hdfs("unrelated") is None
