"""What the organisation already knows: assets, owners, approved services, and where IPs are."""
from __future__ import annotations

import ipaddress
import json
import math
from pathlib import Path

from .config import DATA_DIR, Settings


class Context:
    def __init__(self, settings: Settings):
        self.settings = settings
        data = json.loads(Path(settings.assets_path).read_text(encoding="utf-8"))
        self.hosts: list[dict] = data.get("hosts", [])
        self.users: list[dict] = data.get("users", [])
        self.known_good: list[dict] = data.get("known_good", [])
        self.protected: set[str] = {str(p).lower() for p in data.get("protected", [])}
        self._ip = {h["ip"]: h for h in self.hosts}
        self._name = {h["name"].lower(): h for h in self.hosts}
        self._user = {u["name"].lower(): u for u in self.users}
        self._nets = [ipaddress.ip_network(c) for c in settings.internal_cidrs]
        self._geo = [(ipaddress.ip_network(g["cidr"]), g)
                     for g in json.loads((DATA_DIR / "geo.json").read_text(encoding="utf-8"))]

    # -- network ---------------------------------------------------------------
    def is_internal(self, ip: str | None) -> bool:
        try:
            a = ipaddress.ip_address(ip or "")
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in self._nets)

    def geo(self, ip: str | None) -> dict | None:
        try:
            a = ipaddress.ip_address(ip or "")
        except ValueError:
            return None
        return next((g for n, g in self._geo if a.version == n.version and a in n), None)

    # -- assets ----------------------------------------------------------------
    def host(self, value: str | None) -> dict | None:
        return self._ip.get(value or "") or self._name.get((value or "").lower())

    def user(self, name: str | None) -> dict | None:
        return self._user.get((name or "").lower())

    def host_label(self, ip: str) -> str:
        h = self._ip.get(ip)
        return f"{h['name']} ({ip})" if h else ip

    def is_privileged(self, user: str | None) -> bool:
        return bool((self.user(user) or {}).get("privileged"))

    def workstation_of(self, user: str) -> str | None:
        return next((h["ip"] for h in self.hosts if (h.get("owner") or "").lower() == user.lower()), None)

    def is_protected(self, value: str) -> bool:
        v = value.lower()
        h = self.host(value)
        return v in self.protected or bool(h and (h["name"].lower() in self.protected or h["ip"] in self.protected))

    def known_good_for(self, value: str, source: str | None = None) -> dict | None:
        """An approved service. When the entry names a source, only that source is approved to use it."""
        for k in self.known_good:
            if k["value"] == value and (not k.get("only_from") or source == k["only_from"]):
                return k
        return None

    def describe(self, value: str) -> dict:
        out: dict = {"value": value}
        if h := self.host(value):
            out["host"] = h
        if u := self.user(value):
            out["user"] = u
            out["workstation_ip"] = self.workstation_of(value)
        if k := [k for k in self.known_good if k["value"] == value or k.get("only_from") == value]:
            out["approved_services"] = k
        if self.is_protected(value):
            out["protected"] = "Containment actions on this target are refused by policy."
        if len(out) == 1:
            out["note"] = "Not in the asset inventory."
        return out


def distance_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    la1, lo1, la2, lo2 = map(math.radians, (*a, *b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))
