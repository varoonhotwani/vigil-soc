"""Group alerts into incidents: alerts that share a user, host, or address within a day tell one story."""
from __future__ import annotations

import hashlib
from collections import defaultdict

from .context import Context
from .schema import SEVERITIES, TACTIC_ORDER, TECHNIQUES, Alert, severity_for

WINDOW = 24 * 3600


def _keys(a: Alert, ctx: Context) -> set[str]:
    keys = set()
    users = a.entities.get("user", [])
    if len(users) <= 3:  # a spray touches everyone; its victims alone do not make one story
        for u in users:
            keys.add(f"user:{u}")
            if ws := ctx.workstation_of(u):
                keys.add(f"ip:{ws}")
    for ip in a.entities.get("ip", []):
        keys.add(f"ip:{ip}")
        if owner := (ctx.host(ip) or {}).get("owner"):
            keys.add(f"user:{owner}")
    return keys


def correlate(alerts: list[Alert], ctx: Context) -> list[dict]:
    alerts = sorted(alerts, key=lambda a: a.first_ts)
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    by_key = defaultdict(list)
    for i, a in enumerate(alerts):
        for k in _keys(a, ctx):
            for j in by_key[k]:
                if a.first_ts - alerts[j].last_ts <= WINDOW:
                    parent[find(i)] = find(j)
            by_key[k].append(i)
    groups = defaultdict(list)
    for i in range(len(alerts)):
        groups[find(i)].append(alerts[i])
    return sorted((_incident(g, ctx) for g in groups.values()), key=lambda x: (-x["score"], x["first_ts"]))


def _incident(alerts: list[Alert], ctx: Context) -> dict:
    first = alerts[0]
    digest = hashlib.sha256(f"{first.rule}|{first.evidence[0]}|{sorted(first.entities.items())}".encode()).hexdigest()
    iid = f"INC-{digest[:4].upper()}"
    for n, a in enumerate(alerts, 1):
        a.id = f"{iid}-A{n}"
    tactics = sorted({TECHNIQUES[a.technique][1] for a in alerts}, key=TACTIC_ORDER.index)
    real = [t for t in tactics if t != "Unmapped"]
    # Several stages of an attack in one story is stronger evidence than any single alert.
    score = min(100, max(a.score for a in alerts) + 6 * max(0, len(real) - 1))
    entities = defaultdict(set)
    for a in alerts:
        for k, vs in a.entities.items():
            entities[k].update(vs)
    return dict(id=iid, score=score, severity=severity_for(score), first_ts=min(a.first_ts for a in alerts),
                last_ts=max(a.last_ts for a in alerts), tactics=real, techniques=sorted({a.technique for a in alerts} - {"-"}),
                entities={k: sorted(v) for k, v in entities.items()}, alerts=[a.to_dict() for a in alerts])


def severity_rank(s: str) -> int:
    return SEVERITIES.index(s)
