"""Unsupervised anomaly detection: which host-hours look unlike everything else?

An Isolation Forest scores each internal host's hour of traffic. To keep the result explainable, every alert also names
the features that sit furthest from that host's own normal, measured in robust deviations (median and MAD).
"""
from __future__ import annotations

import math
from collections import defaultdict

import numpy as np
from sklearn.ensemble import IsolationForest

from .dataset import Dataset
from .detections import HOUR, _alert
from .schema import Alert

FEATURES = ["data sent out", "data received", "connections", "different destinations", "different ports", "blocked attempts"]


def host_hours(ds: Dataset):
    groups = defaultdict(list)
    for e in ds.of("flow"):
        if ds.ctx.is_internal(e.src_ip):
            groups[(e.src_ip, int(e.ts // HOUR))].append(e)
    keys = sorted(groups)
    rows = [[math.log1p(sum(e.bytes_out for e in evs)), math.log1p(sum(e.bytes_in for e in evs)), math.log1p(len(evs)),
             math.log1p(len({e.dst_ip for e in evs})), math.log1p(len({e.dst_port for e in evs})),
             math.log1p(sum(e.outcome == "denied" for e in evs))] for evs in (groups[k] for k in keys)]
    return keys, np.array(rows), groups


def detect_anomalies(ds: Dataset, seed: int = 7, min_deviation: float = 6.0) -> list[Alert]:
    keys, X, groups = host_hours(ds)
    if len(keys) < 60:  # too little history to say what normal looks like
        return []
    forest = IsolationForest(n_estimators=200, random_state=seed).fit(X)
    score = -forest.score_samples(X)
    cut = np.median(score) + 4.5 * (np.median(np.abs(score - np.median(score))) * 1.4826 + 1e-9)
    by_host = defaultdict(list)
    for i, (host, _) in enumerate(keys):
        by_host[host].append(i)
    flagged = defaultdict(list)
    for host, idx in by_host.items():
        rows = X[idx]
        mid = np.median(rows, axis=0)
        mad = np.maximum(np.median(np.abs(rows - mid), axis=0) * 1.4826, 0.25)
        for i in idx:
            dev = (X[i] - mid) / mad
            if score[i] > cut and dev.max() >= min_deviation:
                flagged[host].append((i, dev))
    out = []
    for host, hits in flagged.items():
        evs = sorted((e for i, _ in hits for e in groups[keys[i]]), key=lambda e: e.ts)
        peak = np.max([d for _, d in hits], axis=0)
        top = [j for j in np.argsort(-peak)[:2] if peak[j] >= min_deviation / 2]
        why = " and ".join(f"{FEATURES[j]} ({peak[j]:.0f} deviations above its normal)" for j in top)
        hours = len(hits)
        evs = sorted(evs, key=lambda e: (e.outcome == "denied", e.bytes_out), reverse=True)[:40]
        evs.sort(key=lambda e: e.ts)
        out.append(_alert("unusual_traffic", "Unusual host traffic", 38, "-",
                          f"{ds.ctx.host_label(host)} behaved unlike its own history for {hours} hour{'s' if hours > 1 else ''}: {why}.",
                          evs, dict(ip=[host]), dict(hours=hours, isolation_score=round(float(max(score[i] for i, _ in hits)), 3))))
    return out
