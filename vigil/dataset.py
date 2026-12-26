"""An in-memory index over events. Detectors and investigation tools both read from here."""
from __future__ import annotations

from collections import defaultdict

from .context import Context
from .schema import Event


class Dataset:
    def __init__(self, events: list[Event], ctx: Context):
        self.ctx = ctx
        self.events = sorted(events, key=lambda e: e.ts)
        self.by_id = {e.id: e for e in self.events}
        self.by_entity: dict[str, list[Event]] = defaultdict(list)
        for e in self.events:
            for v in {e.user, e.src_ip, e.dst_ip, e.host}:
                if v:
                    self.by_entity[v.lower()].append(e)

    def of(self, *kinds: str) -> list[Event]:
        return [e for e in self.events if e.kind in kinds]

    def about(self, value: str) -> list[Event]:
        found = self.by_entity.get(value.lower(), [])
        if h := self.ctx.host(value):  # a host is known by its name in some logs and its IP in others
            other = h["ip"] if value.lower() == h["name"].lower() else h["name"]
            merged = {e.id: e for e in [*found, *self.by_entity.get(other.lower(), [])]}
            found = sorted(merged.values(), key=lambda e: e.ts)
        return found

    @property
    def span(self) -> tuple[float, float]:
        return (self.events[0].ts, self.events[-1].ts) if self.events else (0.0, 0.0)
