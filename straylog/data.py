"""Download and read the open datasets."""
import csv
import hashlib
import re
import urllib.request
from pathlib import Path

RAW = "https://raw.githubusercontent.com"
FILES = {
    "hdfs_train": f"{RAW}/wuyifan18/DeepLog/master/data/hdfs_train",
    "hdfs_test_normal": f"{RAW}/wuyifan18/DeepLog/master/data/hdfs_test_normal",
    "hdfs_test_abnormal": f"{RAW}/wuyifan18/DeepLog/master/data/hdfs_test_abnormal",
    "hdfs100k.csv": f"{RAW}/logpai/loglizer/master/data/HDFS/HDFS_100k.log_structured.csv",
    "ssh.log": f"{RAW}/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
}
SHA256 = {
    "hdfs_train": "55cb65a39728b0d21ab95d0bb44a586e79e27993d7a799e2f42e8a5d7fb20d49",
    "hdfs_test_normal": "1756d1dbc1614ec7863aef03378e871fec049774d40af62984c358ca3b78d42d",
    "hdfs_test_abnormal": "a1e6c2706bd4df4b068f4b5a06dc1425bfd8d90e68905998d51825dedc563dd0",
    "hdfs100k.csv": "0b18e7d3e0bd991d3fc5d1c8b6a2a172fa268fd533d93a06c8ffe90130f4f213",
    "ssh.log": "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f",
}
DATA = Path(__file__).resolve().parent.parent / "data"


def fetch():
    DATA.mkdir(exist_ok=True)
    for name, url in FILES.items():
        if not (DATA / name).exists():
            print("downloading:", name)
            tmp = DATA / (name + ".part")
            urllib.request.urlretrieve(url, tmp)
            if hashlib.sha256(tmp.read_bytes()).hexdigest() != SHA256[name]:
                tmp.unlink()
                raise RuntimeError(f"{name}: the downloaded file differs from the expected one")
            tmp.rename(DATA / name)


def sequences(name):
    with open(DATA / name) as f:
        return [tuple(map(int, l.split())) for l in f if l.strip()]


def raw_sessions():
    """Blocks in the first 100,000 lines: {block: [(line, event number), ...]}"""
    out = {}
    with open(DATA / "hdfs100k.csv", newline="") as f:
        for r in csv.DictReader(f):
            line = f"{r['Date']} {r['Time']} {r['Pid']} {r['Level']} {r['Component']}: {r['Content']}"
            for b in dict.fromkeys(re.findall(r"blk_-?\d+", r["Content"])):
                out.setdefault(b, []).append((line, int(r["EventId"][1:])))
    return out
