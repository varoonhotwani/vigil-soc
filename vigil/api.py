"""The web API and dashboard. Every data route needs a token; decisions need the approver role."""
from __future__ import annotations

import base64
import hashlib
import re
import threading
from collections import Counter
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__, report
from .config import Analyst, Settings
from .pipeline import Vigil
from .response import Refused
from .simulate import Sim

PAGE = (Path(__file__).parent / "web" / "index.html")


class Approve(BaseModel):
    payload_hash: str = Field(min_length=64, max_length=64)
    note: str = Field("", max_length=600)


class Reject(BaseModel):
    reason: str = Field(min_length=1, max_length=600)


def _spans(a: dict, ds) -> list[list[float]]:
    """When an alert's evidence happened, split wherever it paused for over two hours."""
    out: list[list[float]] = []
    for t in sorted(ds.by_id[i].ts for i in a["evidence"] if i in ds.by_id):
        if out and t - out[-1][1] <= 7200:
            out[-1][1] = t
        else:
            out.append([t, t])
    return out


def overview(v: Vigil) -> dict:
    ds = v.dataset
    start = int(ds.span[0] // 3600)
    bars: dict[str, Counter] = {}
    for e in ds.events:
        bars.setdefault(e.kind, Counter())[int(e.ts // 3600) - start] += 1
    hours = int(ds.span[1] // 3600) - start + 1 if ds.events else 0
    brief = [{k: i.get(k) for k in ("id", "title", "severity", "score", "first_ts", "last_ts", "tactics", "entities")}
             | dict(verdict=(i.get("investigation") or {}).get("verdict"), confidence=(i.get("investigation") or {}).get("confidence"),
                    alerts=[{k: a[k] for k in ("name", "rule", "severity", "first_ts", "last_ts")} | dict(spans=_spans(a, ds)) for a in i["alerts"]]) for i in v.store.incidents()]
    return dict(version=__version__, events=len(ds.events), start=start * 3600, hours=hours,
                volume={k: [c.get(h, 0) for h in range(hours)] for k, c in bars.items()}, files=v.store.files(), incidents=brief,
                actions=v.store.actions(), job=v.job, model=v.llm.model if v.llm else None, connector=v.s.connector, intel=v.intel.providers(), org_tz=v.s.org_tz)


def create_app(settings: Settings, vigil: Vigil | None = None) -> FastAPI:
    v = vigil or Vigil(settings)
    app = FastAPI(title="Vigil", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.vigil = v
    page = PAGE.read_text(encoding="utf-8")
    hashes = " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()}'" for s in re.findall(r"<script>(.*?)</script>", page, re.S))
    csp = (f"default-src 'none'; script-src {hashes}; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
           "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        r = await call_next(request)
        r.headers.update({"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        r.headers.setdefault("Content-Security-Policy", csp if request.url.path == "/" else "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        return r

    def me(request: Request) -> Analyst:
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        who = settings.analysts.get(token)
        if not who:
            raise HTTPException(401, "Enter a valid access token.")
        return who

    def approver(who: Analyst = Depends(me)) -> Analyst:
        if who.role != "approver":
            raise HTTPException(403, "Your account can view incidents but not decide on them.")
        return who

    def incident(iid: str) -> dict:
        inc = v.store.incident(iid)
        if not inc:
            raise HTTPException(404, "There is no such incident.")
        return inc

    def gate(fn, *args):
        try:
            return fn(*args)
        except Refused as e:
            raise HTTPException(409, str(e)) from None

    def start(who: Analyst):
        if v.lock.locked():
            raise HTTPException(409, "An analysis is already running.")
        if not v.store.files():
            raise HTTPException(400, "Add a log file first.")
        v.job = dict(state="running", message="Starting", progress=0)

        def work():
            try:
                v.analyse(who.name)
            except Exception:  # noqa: BLE001 - the job status already carries the message
                pass
        threading.Thread(target=work, daemon=True).start()
        return v.job

    @app.get("/", response_class=HTMLResponse)
    def index():
        return page

    @app.get("/api/overview")
    def get_overview(who: Analyst = Depends(me)):
        return overview(v) | dict(me=dict(name=who.name, role=who.role))

    @app.get("/api/status")
    def status(who: Analyst = Depends(me)):
        return v.job

    @app.get("/api/incidents/{iid}")
    def get_incident(iid: str, who: Analyst = Depends(me)):
        return incident(iid) | dict(actions=v.store.actions(iid))

    @app.get("/api/evidence")
    def evidence(ids: str, who: Analyst = Depends(me)):
        found = v.dataset.by_id
        return [found[i].to_dict() for i in ids.split(",")[:60] if i in found]

    @app.get("/api/incidents/{iid}/report.md", response_class=PlainTextResponse)
    def report_md(iid: str, who: Analyst = Depends(me)):
        return report.markdown(incident(iid), v.store)

    @app.get("/api/incidents/{iid}/report.html", response_class=HTMLResponse)
    def report_html(iid: str, who: Analyst = Depends(me)):
        return report.html_page(incident(iid), v.store)

    @app.post("/api/upload")
    async def upload(file: UploadFile, who: Analyst = Depends(approver)):
        limit = settings.max_upload_mb * 1024 * 1024
        data = await file.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(413, f"Files can be up to {settings.max_upload_mb} MB.")
        name = re.sub(r"[^A-Za-z0-9._ -]", "_", Path(file.filename or "log").name)[:80]
        try:
            return v.ingest(name, data, who.name)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    @app.post("/api/analyse", status_code=202)
    def analyse(who: Analyst = Depends(approver)):
        return start(who)

    @app.post("/api/samples", status_code=202)
    def samples(who: Analyst = Depends(approver)):
        for name, data in Sim().files().items():
            v.ingest(name, data, who.name)
        return start(who)

    @app.post("/api/actions/{aid}/approve")
    def approve(aid: str, body: Approve, who: Analyst = Depends(approver)):
        return gate(v.responder.approve, aid, who.name, body.payload_hash, body.note)

    @app.post("/api/actions/{aid}/reject")
    def reject(aid: str, body: Reject, who: Analyst = Depends(approver)):
        return gate(v.responder.reject, aid, who.name, body.reason)

    @app.post("/api/actions/{aid}/undo")
    def undo(aid: str, who: Analyst = Depends(approver)):
        return gate(v.responder.undo, aid, who.name)

    @app.get("/api/audit")
    def audit(who: Analyst = Depends(me)):
        return dict(entries=v.store.audit_log(), check=v.store.verify_audit())

    return app
