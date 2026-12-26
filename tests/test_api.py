import time

import httpx
import pytest
from fastapi.testclient import TestClient

from conftest import APPROVER, VIEWER, build, by_rule, settings
from vigil.api import create_app
from vigil.config import Settings
from vigil.intel import Intel

H = {"authorization": f"Bearer {APPROVER}"}
G = {"authorization": f"Bearer {VIEWER}"}


@pytest.fixture()
def client(vigil):
    return TestClient(create_app(vigil.s, vigil))


def test_data_needs_a_token(client):
    for path in ("/api/overview", "/api/audit", "/api/incidents/x", "/api/evidence?ids=a"):
        assert client.get(path).status_code == 401
    assert client.get("/").status_code == 200


def test_viewers_cannot_decide(client, vigil):
    a = vigil.store.actions()[0]
    r = client.post(f"/api/actions/{a['id']}/approve", headers=G, json=dict(payload_hash=a["payload_hash"]))
    assert r.status_code == 403 and vigil.store.action(a["id"])["status"] == "proposed"


def test_approve_through_the_api(client, vigil):
    a = vigil.store.actions()[0]
    assert client.post(f"/api/actions/{a['id']}/approve", headers=H, json=dict(payload_hash="0" * 64)).status_code == 409
    r = client.post(f"/api/actions/{a['id']}/approve", headers=H, json=dict(payload_hash=a["payload_hash"]))
    assert r.json()["status"] == "executed" and r.json()["decided_by"] == "varoon"


def test_upload_then_analyse():
    v = build()
    c = TestClient(create_app(v.s, v))
    assert c.post("/api/upload", headers=H, files=dict(file=("x.txt", b"nonsense"))).status_code == 422
    r = c.post("/api/upload", headers=H, files=dict(file=("../../evil.log", b"2026-12-22T10:00:00Z b sshd[1]: Failed password for root from 198.51.100.77 port 4 ssh2")))
    assert r.json()["name"] == "evil.log"
    assert c.post("/api/analyse", headers=H).status_code == 202
    for _ in range(200):
        if c.get("/api/status", headers=H).json()["state"] == "idle":
            break
        time.sleep(.05)
    assert len(c.get("/api/overview", headers=H).json()["incidents"]) == 7


def test_hostile_log_text_is_escaped_in_reports(client, vigil):
    i = by_rule(vigil, "web_probing")
    i["title"] = "<img src=x onerror=alert(1)>"
    vigil.store.save_incident(i)
    page = client.get(f"/api/incidents/{i['id']}/report.html", headers=H).text
    assert "<img" not in page and "&lt;img" in page
    assert "\\<img" in client.get(f"/api/incidents/{i['id']}/report.md", headers=H).text


def test_only_public_addresses_reach_outside_services(vigil):
    asked = []

    def answer(req):
        asked.append(req.url.params["ipAddress"])
        return httpx.Response(200, json=dict(data=dict(abuseConfidenceScore=90, totalReports=5)))
    intel = Intel(Settings(abuseipdb_key="k"), vigil.ctx, httpx.Client(transport=httpx.MockTransport(answer)))
    assert intel.lookup("10.20.1.5")["verdict"] == "internal address"
    assert intel.lookup("203.0.113.45")["verdict"] == "malicious"  # reserved range: answered by the local feed only
    assert intel.lookup("8.8.8.8")["score"] == 90
    assert asked == ["8.8.8.8"]
    broken = Intel(Settings(abuseipdb_key="secret-key"), vigil.ctx, httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    assert "secret-key" not in str(broken.lookup("8.8.8.8"))


def test_short_tokens_are_refused(monkeypatch):
    monkeypatch.setenv("VIGIL_ANALYSTS", "a:short:approver")
    with pytest.raises(ValueError):
        Settings.from_env()


def test_the_demo_export_is_complete(tmp_path):
    import json

    from vigil.export_demo import export
    export(tmp_path)
    data, events = json.loads((tmp_path / "data.json").read_text("utf-8")), json.loads((tmp_path / "events.json").read_text("utf-8"))
    ids = {e["id"] for e in events}
    assert all(set(f["evidence"]) <= ids for i in data["incidents"].values() for f in i["investigation"]["findings"])
    assert 'data-mode="demo"' in (tmp_path / "index.html").read_text("utf-8")
