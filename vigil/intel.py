"""Threat intelligence. A local feed always works; online providers join in when you add a key.

Only public addresses are ever sent to an outside service. Internal and reserved addresses stay here.
"""
from __future__ import annotations

import ipaddress
import json
import time

import httpx

from .config import DATA_DIR, Settings
from .context import Context


def _verdict(score: int) -> str:
    return "malicious" if score >= 75 else "suspicious" if score >= 35 else "no known threat"


class Intel:
    def __init__(self, settings: Settings, ctx: Context, client: httpx.Client | None = None):
        self.s, self.ctx = settings, ctx
        self.http = client or httpx.Client(timeout=8)
        feed = json.loads((DATA_DIR / "threat_feed.json").read_text(encoding="utf-8"))
        self.feed = {i["value"]: i for i in feed["indicators"]}
        self._cache: dict[str, tuple[float, dict]] = {}

    def providers(self) -> list[str]:
        return ["local feed"] + [n for n, k in (("AbuseIPDB", self.s.abuseipdb_key), ("AlienVault OTX", self.s.otx_key),
                                                ("VirusTotal", self.s.virustotal_key)) if k]

    def lookup(self, ip: str) -> dict:
        hit = self._cache.get(ip)
        if hit and time.time() - hit[0] < 3600:
            return hit[1]
        result = self._lookup(ip)
        self._cache[ip] = (time.time(), result)
        return result

    def _lookup(self, ip: str) -> dict:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return dict(indicator=ip, verdict="not an IP address", score=0, sources=[], errors=[])
        geo = self.ctx.geo(ip) or {}
        out = dict(indicator=ip, score=0, sources=[], errors=[], country=geo.get("country"), city=geo.get("city"), network=geo.get("org"))
        if self.ctx.is_internal(ip):
            return out | dict(verdict="internal address", internal=True)
        if known := [k for k in self.ctx.known_good if k["value"] == ip]:
            out["approved_service"] = known[0]
        if f := self.feed.get(ip):
            out["sources"].append(dict(name="local feed", score=f["score"], detail=", ".join(f["tags"]), last_seen=f["last_seen"]))
        if addr.is_global:
            for name, key, fn in (("AbuseIPDB", self.s.abuseipdb_key, self._abuseipdb), ("AlienVault OTX", self.s.otx_key, self._otx),
                                  ("VirusTotal", self.s.virustotal_key, self._virustotal)):
                if key:
                    try:
                        out["sources"].append(dict(name=name) | fn(ip, key))
                    except (httpx.HTTPError, KeyError, ValueError, TypeError) as e:
                        out["errors"].append(f"{name}: {type(e).__name__}")  # never include the request: it carries the key
        out["score"] = max((s["score"] for s in out["sources"]), default=0)
        out["verdict"] = _verdict(out["score"])
        return out

    def _get(self, url: str, **kw) -> dict:
        r = self.http.get(url, **kw)
        r.raise_for_status()
        return r.json()

    def _abuseipdb(self, ip, key):
        d = self._get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                      headers={"Key": key, "Accept": "application/json"})["data"]
        return dict(score=int(d["abuseConfidenceScore"]), detail=f"{d.get('totalReports', 0)} reports in 90 days")

    def _otx(self, ip, key):
        kind = "IPv6" if ":" in ip else "IPv4"
        d = self._get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general", headers={"X-OTX-API-KEY": key})
        n = int(d["pulse_info"]["count"])
        return dict(score=min(90, n * 12), detail=f"in {n} threat reports")

    def _virustotal(self, ip, key):
        s = self._get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"x-apikey": key})["data"]["attributes"]["last_analysis_stats"]
        bad = s.get("malicious", 0) + s.get("suspicious", 0)
        return dict(score=min(100, bad * 12), detail=f"flagged by {bad} of {sum(s.values())} engines")
