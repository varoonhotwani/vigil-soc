"""Export one finished run as a static page: python -m vigil.export_demo OUT_DIR"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

from . import report
from .agents.base import GROUND_RULES
from .agents.investigation import PROMPT, SCHEMA
from .api import PAGE, overview
from .config import Settings
from .pipeline import Vigil
from .response import ACTIONS
from .simulate import Sim
from .store import Store
from .tools import TOOL_SPECS, Toolbox


def export(out: Path) -> None:
    v = Vigil(Settings(), Store())
    for name, data in Sim().files().items():
        v.ingest(name, data)
    incidents = v.analyse()
    values = {x for i in incidents for xs in i["entities"].values() for x in xs}
    values |= {h["name"] for h in v.ctx.hosts} | {h["ip"] for h in v.ctx.hosts} | {u["name"] for u in v.ctx.users}
    boxes = {i["id"]: Toolbox(v.dataset, v.ctx, v.intel, i) for i in incidents}
    box = next(iter(boxes.values()))
    ips = {x for i in incidents for x in i["entities"].get("ip", [])}
    cited = {e for i in incidents for f in i["investigation"]["findings"] for e in f["evidence"]}
    pick = random.Random(1)
    keep = [e for e in v.dataset.events if e.kind in ("login", "ssh") or e.id in cited or {e.src_ip, e.dst_ip} & ips or pick.random() < .03]
    doc = dict(
        overview=overview(v), incidents={i["id"]: i for i in incidents}, audit=v.store.audit_log(),
        reports={i["id"]: report.markdown(i, v.store) for i in incidents},
        context={x: v.ctx.describe(x) for x in sorted(values)}, profiles={x: box.entity_profile(x) for x in sorted(values)},
        intel={x: v.intel.lookup(x) for x in sorted(ips)}, timelines={k: b.incident_timeline() for k, b in boxes.items()},
        prompts=dict(rules=GROUND_RULES, investigate=PROMPT, schema=SCHEMA, tools=TOOL_SPECS, labels={k: a["label"] for k, a in ACTIONS.items()}))
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(PAGE.read_text(encoding="utf-8").replace('data-mode="server"', 'data-mode="demo"', 1), encoding="utf-8")
    (out / "data.json").write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    rows = [{k: getattr(e, k) for k in ("id", "ts", "kind", "outcome", "user", "src_ip", "dst_ip", "host", "raw") if getattr(e, k) is not None} for e in keep]
    (out / "events.json").write_text("[\n" + ",\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows) + "\n]\n", encoding="utf-8")
    print(f"{len(rows):,} events written to {out}")


if __name__ == "__main__":
    export(Path(sys.argv[1] if len(sys.argv) > 1 else "demo"))
