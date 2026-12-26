"""The investigator's tools. All of them only read.

There is deliberately no tool here that changes anything: an agent can recommend containment, but nothing it can call
leads to the executor in response.py.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo

from .context import Context
from .dataset import Dataset
from .intel import Intel
from .schema import iso

S = {"type": "string"}


def _tool(name, description, props, required):
    return dict(name=name, description=description,
                input_schema=dict(type="object", properties=props, required=required, additionalProperties=False))


TOOL_SPECS = [
    _tool("search_events", "Search the log events. Every filter is optional and they combine with AND. Returns matching events with their "
          "evidence ids, oldest first, plus the total count. Use it to confirm a claim, or to see what an account or address did next.",
          dict(entity=S | dict(description="A username, IP address, or host name"),
               kind=dict(type="string", enum=["login", "ssh", "flow", "web"]),
               outcome=dict(type="string", enum=["success", "failure", "allowed", "denied"]),
               after=S | dict(description="UTC time, YYYY-MM-DD HH:MM:SS"), before=S | dict(description="UTC time, YYYY-MM-DD HH:MM:SS"),
               contains=S | dict(description="Text to find in the raw line"), limit=dict(type="integer", description="At most 40")), []),
    _tool("entity_profile", "Summarise what is normal for a user, IP address, or host over the whole log period: activity by type, usual "
          "addresses, places, local hours, and first and last seen.", dict(entity=S), ["entity"]),
    _tool("lookup_intel", "Check an external IP address against threat intelligence and find out who runs the network.", dict(ip=S), ["ip"]),
    _tool("asset_context", "Look up a host, user, or IP in the company inventory: owner, role, importance, approved services, and whether "
          "it is protected from containment.", dict(value=S), ["value"]),
    _tool("incident_timeline", "The incident's alerts in time order, each with its evidence ids.", {}, []),
]


class Toolbox:
    def __init__(self, ds: Dataset, ctx: Context, intel: Intel, incident: dict):
        self.ds, self.ctx, self.intel, self.incident = ds, ctx, intel, incident
        self.seen: set[str] = {i for a in incident["alerts"] for i in a["evidence"]}  # evidence the agent may cite

    def run(self, name: str, args: dict) -> dict:
        if name not in {t["name"] for t in TOOL_SPECS}:
            raise ValueError(f"There is no tool called {name!r}.")
        return getattr(self, name)(**args)

    def search_events(self, entity=None, kind=None, outcome=None, after=None, before=None, contains=None, limit=20) -> dict:
        rows = self.ds.about(entity) if entity else self.ds.events
        a = self._time(after) if after else None
        b = self._time(before) if before else None
        hit = [e for e in rows if (not kind or e.kind == kind) and (not outcome or e.outcome == outcome)
               and (a is None or e.ts >= a) and (b is None or e.ts <= b) and (not contains or contains.lower() in e.raw.lower())]
        page = hit[:max(1, min(int(limit), 40))]
        self.seen |= {e.id for e in page}
        return dict(total=len(hit), shown=len(page), events=[dict(id=e.id, time=iso(e.ts), line=e.raw[:400]) for e in page])

    def _time(self, value: str) -> float:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=ZoneInfo("UTC"))).timestamp()

    def entity_profile(self, entity: str) -> dict:
        evs = self.ds.about(entity)
        if not evs:
            return dict(entity=entity, events=0, note="Nothing in the logs mentions this.")
        tz = ZoneInfo(self.ctx.settings.org_tz)
        ok = [e for e in evs if e.kind in ("login", "ssh") and e.outcome == "success" and e.action != "mfa"]
        out = [e for e in evs if e.kind == "flow" and e.src_ip in (entity, (self.ctx.host(entity) or {}).get("ip"))]
        r = dict(entity=entity, events=len(evs), first_seen=iso(evs[0].ts), last_seen=iso(evs[-1].ts),
                 by_type=dict(Counter(f"{e.kind} {e.outcome}" for e in evs)))
        if ok:
            r["logins_from"] = [dict(ip=ip, place=(self.ctx.geo(ip) or {}).get("city") or "internal", count=n)
                                for ip, n in Counter(e.src_ip for e in ok).most_common(6)]
            r["usual_local_hours"] = sorted({datetime.fromtimestamp(e.ts, tz).hour for e in ok})
        if out:
            r["megabytes_sent_by_day"] = {d: round(n / 1e6, 1) for d, n in sorted(_sum(out).items())}
            r["top_destinations"] = [dict(ip=ip, connections=n) for ip, n in Counter(e.dst_ip for e in out).most_common(5)]
        return r

    def lookup_intel(self, ip: str) -> dict:
        return self.intel.lookup(ip)

    def asset_context(self, value: str) -> dict:
        return self.ctx.describe(value)

    def incident_timeline(self) -> dict:
        return dict(alerts=[dict(time=iso(a["first_ts"]), alert=a["name"], technique=a["technique"], detail=a["summary"],
                                 evidence=a["evidence"][:4] + a["evidence"][-2:] if len(a["evidence"]) > 6 else a["evidence"],
                                 evidence_total=len(a["evidence"]))
                            for a in sorted(self.incident["alerts"], key=lambda a: a["first_ts"])])


def _sum(evs):
    c: Counter = Counter()
    for e in evs:
        c[iso(e.ts)[:10]] += e.bytes_out
    return c
