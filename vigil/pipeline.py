"""Run the agents in order and store the result: detect -> investigate -> propose containment -> report."""
from __future__ import annotations

import threading
import time

from .agents.base import Tracer
from .agents.detection import detect
from .agents.investigation import final_severity, investigate
from .agents.reporting import write_report
from .config import Settings
from .context import Context
from .dataset import Dataset
from .intel import Intel
from .llm import LLM, LLMError
from .parsers import parse
from .response import Refused, Responder
from .store import Store
from .tools import Toolbox


class Vigil:
    def __init__(self, settings: Settings, store: Store | None = None):
        self.s = settings
        self.ctx = Context(settings)
        self.store = store or Store(settings.db_path)
        self.intel = Intel(settings, self.ctx)
        self.responder = Responder(settings, self.ctx, self.store)
        self.llm = LLM(settings) if settings.llm_provider != "none" else None
        self.lock = threading.Lock()
        self.job = dict(state="idle", message="", progress=0.0)
        self._ds: Dataset | None = None

    @property
    def dataset(self) -> Dataset:
        if self._ds is None:
            self._ds = Dataset(self.store.events(), self.ctx)
        return self._ds

    def ingest(self, name: str, data: bytes, actor: str = "system") -> dict:
        taken = {f["prefix"] for f in self.store.files() if f["name"] != name}
        record, events = parse(name, data, self.ctx, taken)
        self.store.add_file(record, events)
        self._ds = None
        self.store.audit(actor, "log file added", dict(file=name, sha256=record["sha256"], events=record["parsed"], skipped=record["skipped"]))
        return record

    def analyse(self, actor: str = "system") -> list[dict]:
        if not self.lock.acquire(blocking=False):
            raise RuntimeError("An analysis is already running.")
        try:
            self._step("Looking for threats", .05)
            tracer = Tracer()
            incidents = detect(self.dataset, self.llm, tracer)
            self.store.audit(actor, "analysis started", dict(events=len(self.dataset.events), incidents=len(incidents), model=self.llm.model if self.llm else "none"))
            for n, inc in enumerate(incidents):
                self._step(f"Investigating {inc['title']}", .1 + .9 * n / len(incidents))
                self._work(inc, list(tracer.steps))
            self.store.keep_only([i["id"] for i in incidents])
            self._step("Done", 1, "idle")
            return self.store.incidents()
        except Exception as e:
            self._step(f"Analysis stopped: {e}", 0, "failed")
            raise
        finally:
            self.lock.release()

    def _step(self, message, progress, state="running"):
        self.job = dict(state=state, message=message, progress=round(progress, 2))

    def _work(self, inc: dict, before: list[dict]) -> None:
        tracer = Tracer()
        tracer.steps = before
        box = Toolbox(self.dataset, self.ctx, self.intel, inc)
        inv = investigate(inc, box, self.llm, tracer, self.s.llm_max_steps)
        inc["severity_by_rules"], inc["severity"] = inc["severity"], final_severity(inc, inv["verdict"])
        self.store.save_incident(inc)  # the gate re-reads the incident, so it must exist before anything is proposed
        self.store.drop_open_proposals(inc["id"])
        refused = []
        for a in inv["actions"]:
            try:
                self.responder.propose(inc, a["type"], a["target"], a["reason"], "Investigation agent", self.dataset)
            except Refused as e:
                refused.append(dict(a, why=str(e)))
        if inv["actions"]:
            tracer.add("Investigation", "note", f"Proposed {len(inv['actions']) - len(refused)} containment actions",
                       "Nothing runs until a person approves it." + (f" Policy refused {len(refused)}." if refused else ""))
        report = write_report(inc, inv, box, self.llm, tracer)
        inc.update(investigation={k: v for k, v in inv.items() if k != "actions"}, refused_actions=refused, report=report, trace=tracer.steps, finished=time.time())
        self.store.save_incident(inc)


__all__ = ["Vigil", "LLMError"]
