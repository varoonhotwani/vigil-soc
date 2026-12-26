"""Measure the detectors and the playbook against logs whose attacks are known.

The logs are synthetic and were written alongside the rules, so read these numbers as a regression test, not as a
promise about a real network. The hard setting shows what slower, noisier attackers get past. Seeds 100-109 and
500-509 were used while tuning, so the default starts at 2000.
"""
from __future__ import annotations

from collections import Counter

from .config import Settings
from .pipeline import Vigil
from .simulate import Sim
from .store import Store


def run(difficulty: str, seed: int, attacks: bool = True):
    sim = Sim(seed=seed, difficulty=difficulty, attacks=attacks)
    v = Vigil(Settings(), Store())
    for name, data in sim.files().items():
        v.ingest(name, data)
    return sim.labels, v.analyse()


def _has(inc: dict, entity: str) -> bool:
    return any(entity in vs for vs in inc["entities"].values())


def evaluate(seeds: int = 10, first: int = 2000) -> dict:
    out = {}
    for difficulty in ("normal", "hard"):
        c, missed = Counter(), Counter()
        for seed in range(first, first + seeds):
            labels, incidents = run(difficulty, seed)
            used = set()
            for lab in labels:
                hits = [i for i in incidents if _has(i, lab["entity"]) and set(i["techniques"]) & set(lab["techniques"])]
                hits.sort(key=lambda i: sum(map(len, i["entities"].values())))  # a spray names every user, so prefer the most specific match
                used |= {i["id"] for i in hits}
                c["stories"] += 1
                c["found"] += bool(hits)
                c["right_verdict"] += bool(hits) and hits[0]["investigation"]["verdict"] == lab["verdict"]
                if lab["verdict"] == "malicious":
                    got = {t for i in hits for t in i["techniques"]}
                    c["techniques"] += len(lab["techniques"])
                    c["techniques_found"] += len(got & set(lab["techniques"]))
                    missed.update(set(lab["techniques"]) - got)
            c["extra_incidents"] += len([i for i in incidents if i["id"] not in used])
        quiet = sum(len(run(difficulty, first + 1000 + s, attacks=False)[1]) for s in range(seeds)) if difficulty == "normal" else None
        out[difficulty] = dict(runs=seeds, stories=c["stories"], stories_found=c["found"], verdicts_right=c["right_verdict"], attack_techniques=c["techniques"],
                               techniques_found=c["techniques_found"], unexplained_extra_incidents=c["extra_incidents"], most_missed=dict(missed.most_common()),
                               **({} if quiet is None else dict(false_incidents_on_quiet_logs=quiet)))
    return out
