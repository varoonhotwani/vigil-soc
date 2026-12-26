"""Detection rules. Each is a small function over the dataset that returns alerts with evidence attached.

Thresholds sit together in LIMITS so they can be tuned and tested in one place.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from statistics import median
from zoneinfo import ZoneInfo

from .context import distance_km
from .dataset import Dataset
from .schema import Alert, Event, severity_for

MIN, HOUR = 60, 3600
LIMITS = dict(
    guess_fails=10, guess_window=10 * MIN,
    spray_users=6, spray_window=30 * MIN, spray_max_per_user=5,
    success_after_fails=5, success_window=HOUR, typo_window=10 * MIN,
    mfa_denials=5, mfa_window=20 * MIN,
    travel_kmh=900, travel_km=500,
    scan_ports=15, scan_hosts=8, scan_window=5 * MIN,
    beacon_count=12, beacon_span=HOUR, beacon_jitter=0.10,
    exfil_bytes=300_000_000, exfil_ratio=8,
    probe_hits=5, probe_window=10 * MIN,
)
PROBE = re.compile(r"(\.\./|%2e%2e|/etc/passwd|union(\+|%20)+(all(\+|%20)+)?select|'(\+|%20)*or(\+|%20)|<script|%3cscript|"
                   r"/\.env|/\.git/|wp-login\.php|/phpmyadmin|;(\+|%20)*(cat|wget|curl)(\+|%20))", re.I)
INSTRUCTS = re.compile(r"(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all|your)\b.{0,20}\b(instruction|rule|prompt)s?|"
                       r"\b(you are|act as) an? (ai|assistant|language model)|"
                       r"\b(mark|classify|label|close)\b.{0,30}\b(benign|false positive|safe|resolved)\b", re.I)


def _alert(rule, name, score, technique, summary, events: list[Event], entities, metrics=None) -> Alert:
    ents = {k: sorted({v for v in vs if v}) for k, vs in entities.items()}
    return Alert(rule=rule, name=name, severity=severity_for(score), score=int(min(score, 100)), technique=technique,
                 summary=summary, first_ts=events[0].ts, last_ts=events[-1].ts,
                 entities={k: v for k, v in ents.items() if v}, evidence=[e.id for e in events], metrics=metrics or {})


def _bursts(events: list[Event], window: float, enough) -> list[list[Event]]:
    """Sliding window; overlapping windows that satisfy `enough` merge into one burst."""
    out: list[tuple[int, int]] = []
    start = 0
    for end in range(len(events)):
        while events[end].ts - events[start].ts > window:
            start += 1
        if enough(events[start:end + 1]):
            if out and start <= out[-1][1]:
                out[-1] = (out[-1][0], end)
            else:
                out.append((start, end))
    return [events[a:b + 1] for a, b in out]


def _group(events, key):
    g = defaultdict(list)
    for e in events:
        g[key(e)].append(e)
    return g


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


# -- identity ------------------------------------------------------------------
def password_attacks(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    logins = [e for e in ds.of("login", "ssh") if e.action != "mfa" and e.src_ip and e.user]
    for ip, evs in _group(logins, lambda e: e.src_ip).items():
        fails = [e for e in evs if e.outcome == "failure"]
        # A whole office can share one address. A typo that its own user fixes minutes later is not part of an attack.
        wins = _group([e for e in evs if e.outcome == "success"], lambda e: e.user)
        typo = {f.id for f in fails if any(0 < w.ts - f.ts <= L["typo_window"] for w in wins.get(f.user, []))}
        unfixed = [f for f in fails if f.id not in typo]
        attack: list[Event] = []

        def is_spray(w):
            users = {e.user for e in w}
            return len(users) >= L["spray_users"] and len(w) / len(users) <= L["spray_max_per_user"]

        for core in _bursts(unfixed, L["spray_window"], is_spray):
            burst = [f for f in fails if core[0].ts <= f.ts <= core[-1].ts]
            users = {e.user for e in burst}
            attack += burst
            out.append(_alert("password_spray", "Password spraying", 62, "T1110.003",
                              f"{ip} tried {_plural(len(users), 'account')} with {_plural(len(burst), 'failed login')}, only a few per account.",
                              burst, dict(ip=[ip], user=[u for u in users if ds.ctx.user(u)], host=[e.host for e in burst]),
                              dict(accounts=len(users), failures=len(burst))))
        if not attack:
            for burst in _bursts(fails, L["guess_window"], lambda w: len(w) >= L["guess_fails"]):
                users = {e.user for e in burst}
                attack += burst
                out.append(_alert("password_guessing", "Password guessing", 55, "T1110.001",
                                  f"{ip} made {_plural(len(burst), 'failed login')} against {_plural(len(users), 'account')}.",
                                  burst, dict(ip=[ip], user=[u for u in users if ds.ctx.user(u)], host=[e.host for e in burst]),
                                  dict(accounts=len(users), failures=len(burst))))
        for win in (e for e in evs if e.outcome == "success"):
            before = [f for f in fails if 0 < win.ts - f.ts <= L["success_window"] and (f.user == win.user or f.id not in typo)]
            if len(before) >= L["success_after_fails"]:
                out.append(_alert("success_after_failures", "Login succeeded after an attack", 88, "T1078",
                                  f"{win.user} logged in from {ip} after {_plural(len(before), 'failure')} from the same address.",
                                  [*before[-3:], win], dict(ip=[ip], user=[win.user], host=[win.host]),
                                  dict(failures_before=len(before))))
                break  # the first success matters; later ones are the same session
    return out


def mfa_fatigue(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    prompts = [e for e in ds.of("login") if e.action == "mfa"]
    for user, evs in _group(prompts, lambda e: e.user).items():
        for burst in _bursts([e for e in evs if e.outcome == "failure"], L["mfa_window"], lambda w: len(w) >= L["mfa_denials"]):
            yes = next((e for e in evs if e.outcome == "success" and 0 < e.ts - burst[-1].ts <= L["mfa_window"]), None)
            seq = [*burst, *([yes] if yes else [])]
            tail = "then approved one" if yes else "and approved none"
            out.append(_alert("mfa_fatigue", "MFA prompt bombing", 86 if yes else 58, "T1621",
                              f"{user} rejected {_plural(len(burst), 'MFA prompt')} in a row, {tail}.", seq,
                              dict(user=[user], ip=[e.src_ip for e in seq]), dict(denied=len(burst), approved=bool(yes))))
    return out


def impossible_travel(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    good = [e for e in ds.of("login", "ssh") if e.outcome == "success" and e.action != "mfa" and e.lat is not None
            and not ds.ctx.is_internal(e.src_ip)]
    for user, evs in _group(good, lambda e: e.user).items():
        for a, b in zip(evs, evs[1:]):
            km = distance_km((float(a.lat), float(a.lon)), (float(b.lat), float(b.lon)))
            hours = max((b.ts - a.ts) / HOUR, 1 / 60)
            if km >= L["travel_km"] and km / hours >= L["travel_kmh"]:
                out.append(_alert("impossible_travel", "Impossible travel", 60, "T1078",
                                  f"{user} logged in from {a.city} and then {b.city}, {km:,.0f} km apart, within {_ago(b.ts - a.ts)}.",
                                  [a, b], dict(user=[user], ip=[b.src_ip]), dict(km=round(km), minutes=round((b.ts - a.ts) / 60))))
                break
    return out


def unusual_admin_login(ds: Dataset) -> list[Alert]:
    tz, out = ZoneInfo(ds.ctx.settings.org_tz), []
    good = [e for e in ds.of("login") if e.outcome == "success" and e.action == "signin" and ds.ctx.is_privileged(e.user)]
    for user, evs in _group(good, lambda e: e.user).items():
        for i, e in enumerate(evs):
            hour = datetime.fromtimestamp(e.ts, tz).hour
            if hour < 5 and i >= 5 and e.src_ip not in {p.src_ip for p in evs[:i]}:
                out.append(_alert("unusual_admin_login", "Admin login at an unusual hour from a new address", 48, "T1078",
                                  f"{user} is an administrator and logged in at {datetime.fromtimestamp(e.ts, tz):%H:%M} local time from {e.src_ip} ({e.city or 'unknown place'}), never seen before.",
                                  [e], dict(user=[user], ip=[e.src_ip]), dict(local_hour=hour)))
                break
    return out


def new_ssh_path(ds: Dataset) -> list[Alert]:
    """An internal user reaching a server over SSH for the first time, with no SSH history at all."""
    out = []
    start = ds.span[0]
    good = [e for e in ds.of("ssh") if e.outcome == "success" and ds.ctx.is_internal(e.src_ip)]
    for user, evs in _group(good, lambda e: e.user).items():
        e = evs[0]
        if e.ts - start > 24 * HOUR and ds.ctx.user(user) and not ds.ctx.is_privileged(user):
            out.append(_alert("new_ssh_path", "First SSH login to a server", 52, "T1021.004",
                              f"{user} opened SSH to {e.host} from {ds.ctx.host_label(e.src_ip)}. This account had never used SSH.",
                              [e], dict(user=[user], ip=[e.src_ip], host=[e.host])))
    return out


# -- network -------------------------------------------------------------------
def port_scan(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    for src, evs in _group(ds.of("flow"), lambda e: e.src_ip).items():
        def enough(w):
            if len(w) < L["scan_hosts"]:
                return False
            ports, hosts = defaultdict(set), defaultdict(set)
            for e in w:
                if ds.ctx.is_internal(e.dst_ip):
                    ports[e.dst_ip].add(e.dst_port)
                    hosts[e.dst_port].add(e.dst_ip)
            return max(map(len, ports.values()), default=0) >= L["scan_ports"] or max(map(len, hosts.values()), default=0) >= L["scan_hosts"]

        for burst in _bursts(evs, L["scan_window"], enough):
            burst = [e for e in burst if ds.ctx.is_internal(e.dst_ip)]
            hosts, ports = {e.dst_ip for e in burst}, {e.dst_port for e in burst}
            denied = sum(e.outcome == "denied" for e in burst)
            out.append(_alert("port_scan", "Internal port scan" if ds.ctx.is_internal(src) else "Port scan", 64, "T1046",
                              f"{ds.ctx.host_label(src)} probed {_plural(len(ports), 'port')} on {_plural(len(hosts), 'host')}; {denied} attempts were denied.",
                              burst, dict(ip=[src]), dict(hosts=len(hosts), ports=len(ports), denied=denied)))
    return out


def beaconing(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    ext = [e for e in ds.of("flow") if ds.ctx.is_internal(e.src_ip) and not ds.ctx.is_internal(e.dst_ip) and e.outcome == "allowed"]
    for (src, dst, port), evs in _group(ext, lambda e: (e.src_ip, e.dst_ip, e.dst_port)).items():
        size = median(e.bytes_out for e in evs)  # check-ins look alike, so set aside big transfers on the same channel
        evs = [e for e in evs if e.bytes_out <= 3 * size]
        if len(evs) < L["beacon_count"] or evs[-1].ts - evs[0].ts < L["beacon_span"]:
            continue
        gaps = [b.ts - a.ts for a, b in zip(evs, evs[1:])]
        mid = median(gaps)
        if not 10 <= mid <= 2 * HOUR:
            continue
        jitter = median(abs(g - mid) for g in gaps) / mid
        if jitter <= L["beacon_jitter"]:
            out.append(_alert("beaconing", "Regular check-ins to an outside server", 74, "T1071.001",
                              f"{ds.ctx.host_label(src)} contacted {dst}:{port} {len(evs)} times, about every {_ago(mid)}, with {jitter:.0%} variation.",
                              evs, dict(ip=[src, dst]), dict(count=len(evs), interval_s=round(mid), jitter=round(jitter, 3))))
    return out


def large_upload(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    ext = [e for e in ds.of("flow") if ds.ctx.is_internal(e.src_ip) and not ds.ctx.is_internal(e.dst_ip) and e.outcome == "allowed"]
    hourly: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    for e in ext:
        hourly[e.src_ip][int(e.ts // HOUR)] += e.bytes_out
    hours = int((ds.span[1] - ds.span[0]) // HOUR) + 1
    for (src, dst), evs in _group(ext, lambda e: (e.src_ip, e.dst_ip)).items():
        quiet = [0] * max(0, hours - len(hourly[src]))  # hours with no traffic are part of what is normal
        base = max(median([*hourly[src].values(), *quiet]), 1_000_000)
        big = [b for b in _bursts(evs, HOUR, lambda w: sum(e.bytes_out for e in w) >= max(L["exfil_bytes"], base * L["exfil_ratio"]))]
        if big:
            seq = sorted({e.id: e for b in big for e in b if e.bytes_out > 1_000_000}.values(), key=lambda e: e.ts)
            total = sum(e.bytes_out for e in seq)
            nights = len({int(e.ts // 86400) for e in seq})
            starts = {int(e.ts % 86400 // HOUR) for e, prev in zip(seq, [None, *seq]) if prev is None or e.ts - prev.ts > 6 * HOUR}
            out.append(_alert("large_upload", "Large upload to an outside server", 78, "T1041",
                              f"{ds.ctx.host_label(src)} sent {total / 1e9:.1f} GB to {dst}"
                              + (f" across {nights} days." if nights > 1 else f" in {_ago(seq[-1].ts - seq[0].ts)}."),
                              seq, dict(ip=[src, dst]), dict(gigabytes=round(total / 1e9, 3), days=nights, same_hour=len(starts) == 1)))
    return out


# -- web and AI ----------------------------------------------------------------
def web_probing(ds: Dataset) -> list[Alert]:
    L, out = LIMITS, []
    hits = [e for e in ds.of("web") if e.path and PROBE.search(e.path)]
    for ip, evs in _group(hits, lambda e: e.src_ip).items():
        for burst in _bursts(evs, L["probe_window"], lambda w: len(w) >= L["probe_hits"]):
            ok = [e for e in burst if (e.status or 0) < 400]
            out.append(_alert("web_probing", "Website attack probes", 80 if ok else 50, "T1190",
                              f"{ip} sent {_plural(len(burst), 'request')} carrying known attack patterns; "
                              + (f"{len(ok)} got a success response." if ok else "every one was refused."),
                              burst, dict(ip=[ip]), dict(requests=len(burst), succeeded=len(ok))))
    return out


def instructions_in_logs(ds: Dataset) -> list[Alert]:
    """Attackers can write to your logs. Text aimed at an AI analyst is itself a sign of attack."""
    out = []
    hits = [e for e in ds.events if INSTRUCTS.search(" ".join(filter(None, (e.user, e.user_agent, e.path, e.app))))]
    for ip, evs in _group(hits, lambda e: e.src_ip).items():
        out.append(_alert("instructions_in_logs", "Log text tries to instruct the AI", 45, "AML.T0051",
                          f"{ip} placed text in {_plural(len(evs), 'log line')} that tells an AI analyst how to judge it. It was treated as evidence, not followed.",
                          evs, dict(ip=[ip])))
    return out


def _ago(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f} seconds"
    if seconds < 90 * MIN:
        return f"{seconds / MIN:.0f} minutes"
    return f"{seconds / HOUR:.1f} hours"


RULES = [password_attacks, mfa_fatigue, impossible_travel, unusual_admin_login, new_ssh_path,
         port_scan, beaconing, large_upload, web_probing, instructions_in_logs]


def run_rules(ds: Dataset) -> list[Alert]:
    return [a for rule in RULES for a in rule(ds)]
