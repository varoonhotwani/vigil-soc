"""Turn raw logs into normalised events.

Log fields are written by whoever connects to you, including attackers. Parsers never evaluate them, and the SSH
pattern takes the *last* "from <ip> port <n>" so a crafted username cannot forge the source address.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import PurePath
from zoneinfo import ZoneInfo

from .context import Context
from .schema import Event

SSH = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (?P<host>\S+) sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+")
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) '
    r'(?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def clean(text: str, limit: int = 1000) -> str:
    """Drop control and bidirectional characters that can hide or reorder text on screen."""
    return CONTROL.sub("\ufffd", text)[:limit]


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", PurePath(name).stem.lower()).strip("-")[:24] or "log"


def detect_kind(text: str) -> str:
    head = [ln for ln in text.splitlines()[:50] if ln.strip()]
    if not head:
        raise ValueError("The file is empty.")
    if head[0].lstrip().startswith("{"):
        return "login"
    if sum(bool(SSH.match(ln)) or "sshd" in ln for ln in head) > len(head) / 3:
        return "ssh"
    if sum(bool(WEB.match(ln)) for ln in head) > len(head) / 2:
        return "web"
    if "," in head[0] and re.search(r"src|source", head[0], re.I):
        return "flow"
    raise ValueError("Unknown log format. Supported: sshd auth.log, sign-in JSON lines, network flow CSV, "
                     "and Apache/Nginx combined access logs.")


def _iso_ts(value: str, tz) -> float:
    if re.fullmatch(r"\d+(\.\d+)?", value):
        n = float(value)
        return n / 1000 if n > 1e11 else n
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (d if d.tzinfo else d.replace(tzinfo=tz)).timestamp()


def _syslog_ts(value: str, tz, now: datetime) -> float:
    if value[0].isdigit():
        return _iso_ts(value, tz)
    # Classic syslog has no year. Use this year, or last year when that would be in the future.
    d = datetime.strptime(f"{now.year} {' '.join(value.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    if d > now + timedelta(days=1):
        d = d.replace(year=now.year - 1)
    return d.timestamp()


def _pick(row: dict, *names, default=None):
    for n in names:
        cur = row
        for part in n.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur not in (None, ""):
            return cur
    return default


def _login(row: dict, tz) -> dict:
    """Sign-in records: a plain schema, Microsoft Entra ID exports, or Windows security events."""
    event_id = str(_pick(row, "EventID", "EventId", "Event.System.EventID", default=""))
    if event_id and event_id not in ("4624", "4625"):
        raise ValueError(f"Windows event {event_id} is not a logon")
    code = _pick(row, "status.errorCode")
    result = str(_pick(row, "result", "outcome", "conditionalAccessStatus", default="")).lower()
    ok = event_id == "4624" if event_id else code in (0, "0") if code is not None else result in ("success", "ok", "allowed", "approved")
    return dict(
        ts=_iso_ts(str(_pick(row, "timestamp", "time", "ts", "createdDateTime", "TimeCreated", "@timestamp")), tz),
        kind="login",
        action="mfa" if _pick(row, "type", "action") == "mfa" else "signin",
        outcome="success" if ok else "failure",
        user=_pick(row, "user", "userPrincipalName", "TargetUserName", "username"),
        src_ip=_pick(row, "ip", "src_ip", "ipAddress", "IpAddress"),
        app=_pick(row, "app", "appDisplayName"),
        user_agent=_pick(row, "user_agent", "userAgent"),
        country=_pick(row, "country", "location.countryOrRegion"),
        city=_pick(row, "city", "location.city"),
        lat=_pick(row, "lat", "location.geoCoordinates.latitude"),
        lon=_pick(row, "lon", "location.geoCoordinates.longitude"))


def _flow(row: dict, tz) -> dict:
    act = str(_pick(row, "action", default="allow")).lower()
    return dict(
        ts=_iso_ts(str(_pick(row, "ts", "timestamp", "time", "start")), tz), kind="flow", action="connect",
        outcome="denied" if act in ("deny", "denied", "drop", "block", "reject") else "allowed",
        src_ip=_pick(row, "src_ip", "source_ip", "srcaddr", "src"), dst_ip=_pick(row, "dst_ip", "dest_ip", "dstaddr", "dst"),
        dst_port=int(_pick(row, "dst_port", "dest_port", "dstport", default=0)),
        bytes_out=int(_pick(row, "bytes_out", "bytes_sent", "bytes", default=0)),
        bytes_in=int(_pick(row, "bytes_in", "bytes_received", default=0)))


def parse(name: str, data: bytes, ctx: Context, taken: set[str] = frozenset(), now: datetime | None = None):
    """Return (file record, events). Lines that cannot be read are counted, never silently dropped."""
    now = now or datetime.now(timezone.utc)
    tz = ZoneInfo(ctx.settings.log_tz)
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    kind = detect_kind(text)
    prefix = slug(name)
    n = 2
    while prefix in taken:
        prefix = f"{slug(name)}-{n}"
        n += 1
    lines = text.splitlines()
    events: list[Event] = []
    skipped = 0
    header = next(csv.reader([lines[0]])) if kind == "flow" else None
    for i, raw in enumerate(lines, 1):
        if not raw.strip() or (kind == "flow" and i == 1):
            continue
        try:
            if kind == "ssh":
                m = SSH.match(raw)
                if not m:
                    skipped += "Failed" in raw or "Accepted" in raw
                    continue  # other sshd chatter is expected
                f = dict(ts=_syslog_ts(m["ts"], tz, now), kind="ssh", action="ssh_login", host=m["host"],
                         outcome="success" if m["result"] == "Accepted" else "failure", user=m["user"], src_ip=m["ip"])
                if h := ctx.host(m["host"]):
                    f["dst_ip"] = h["ip"]
            elif kind == "web":
                m = WEB.match(raw)
                if not m:
                    raise ValueError("not a combined log line")
                f = dict(ts=datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").timestamp(), kind="web", action="request",
                         outcome="denied" if int(m["status"]) >= 400 else "allowed", src_ip=m["ip"], path=clean(m["path"], 500),
                         status=int(m["status"]), bytes_out=int(m["size"]) if m["size"] != "-" else 0,
                         user_agent=m["ua"] or None, user=m["user"] if m["user"] != "-" else None)
            elif kind == "login":
                f = _login(json.loads(raw), tz)
            else:
                f = _flow(dict(zip(header, next(csv.reader(io.StringIO(raw))))), tz)
        except (ValueError, TypeError, KeyError, AttributeError, StopIteration, csv.Error):
            skipped += 1
            continue
        for k in ("user", "user_agent", "app", "host", "city", "country", "src_ip", "dst_ip"):
            if f.get(k) is not None:
                f[k] = clean(str(f[k]), 300)
        if f.get("user"):
            f["user"] = f["user"].split("@")[0].lower() if "@" in f["user"] and " " not in f["user"] else f["user"].lower()
        if f.get("lat") is None and (g := ctx.geo(f.get("src_ip"))):
            f.update(country=g["country"], city=g["city"], lat=g["lat"], lon=g["lon"])
        events.append(Event(id=f"{prefix}:{i}", raw=clean(raw), file=name, line=i, **f))
    if not events:
        raise ValueError(f"No readable events in {name}.")
    record = dict(name=name, prefix=prefix, kind=kind, sha256=hashlib.sha256(data).hexdigest(),
                  lines=len(lines), parsed=len(events), skipped=skipped)
    return record, events
