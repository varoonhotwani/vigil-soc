"""The promise that matters most: nothing runs without a person's approval of that exact action."""
import ast
import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

import httpx
import pytest

import vigil.agents
from conftest import build, by_rule, settings
from vigil.response import Refused
from vigil.tools import TOOL_SPECS, Toolbox


def first(v, rule="mfa_fatigue"):
    return v.store.actions(by_rule(v, rule)["id"])[0]


def test_nothing_runs_before_approval(vigil):
    assert {a["status"] for a in vigil.store.actions()} == {"proposed"}
    a = first(vigil)
    with pytest.raises(Refused, match="No human"):
        vigil.responder.execute(a["id"])
    assert vigil.store.action(a["id"])["status"] == "proposed"


def test_approval_runs_once_and_is_recorded(vigil):
    a = first(vigil)
    done = vigil.responder.approve(a["id"], "varoon", a["payload_hash"], "confirmed by phone")
    assert (done["status"], done["decided_by"]) == ("executed", "varoon")
    with pytest.raises(Refused):
        vigil.responder.approve(a["id"], "varoon", a["payload_hash"])
    with pytest.raises(Refused):
        vigil.responder.execute(a["id"])
    assert [e["event"] for e in vigil.store.audit_log()][-2:] == ["action approved", "action executed"]


def test_approval_is_for_the_exact_payload_the_person_saw(vigil):
    with pytest.raises(Refused, match="changed"):
        vigil.responder.approve(first(vigil)["id"], "varoon", "0" * 64)


def test_a_payload_changed_after_approval_does_not_run(vigil):
    a = first(vigil)
    vigil.store.approve(a["id"], "varoon", a["payload_hash"], "")
    vigil.store.db.execute("UPDATE actions SET payload=? WHERE id=?", (json.dumps(a["payload"] | {"target": "198.51.100.200"}), a["id"]))
    with pytest.raises(Refused, match="no longer matches"):
        vigil.responder.execute(a["id"])


@pytest.mark.parametrize("kind,target", [
    ("isolate_host", "DC-01"), ("disable_account", "breakglass"), ("block_ip", "198.51.100.200"), ("block_ip", "10.20.4.18"),
    ("block_ip", "192.0.2.99"), ("block_ip", "203.0.113.45; reboot"), ("wipe_host", "WS-18"), ("disable_account", "nobody")])
def test_policy_refuses_bad_targets(vigil, kind, target):
    with pytest.raises(Refused):
        vigil.responder.propose(by_rule(vigil, "mfa_fatigue"), kind, target, "x", "test", vigil.dataset)


def test_reject_needs_a_reason_and_undo_works(vigil):
    a, b = vigil.store.actions(by_rule(vigil, "mfa_fatigue")["id"])[:2]
    with pytest.raises(Refused):
        vigil.responder.reject(b["id"], "varoon", " ")
    assert vigil.responder.reject(b["id"], "varoon", "user is travelling")["status"] == "rejected"
    vigil.responder.approve(a["id"], "varoon", a["payload_hash"])
    assert vigil.responder.undo(a["id"], "varoon")["status"] == "undone"


def test_a_decision_survives_a_new_analysis(vigil):
    a = first(vigil)
    vigil.responder.reject(a["id"], "varoon", "handled by hand")
    vigil.analyse()
    assert vigil.store.action(a["id"])["status"] == "rejected"


def test_the_agents_cannot_reach_the_executor(vigil):
    inc = by_rule(vigil, "mfa_fatigue")
    box = Toolbox(vigil.dataset, vigil.ctx, vigil.intel, inc)
    assert {t["name"] for t in TOOL_SPECS} == {"search_events", "entity_profile", "lookup_intel", "asset_context", "incident_timeline"}
    with pytest.raises(ValueError):
        box.run("execute", {})
    for f in Path(vigil_agents_dir()).glob("*.py"):  # agent code may read the action catalogue, never the Responder
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("response"):
                assert [n.name for n in node.names] == ["ACTIONS"]


def vigil_agents_dir():
    return Path(vigil.agents.__file__).parent


def test_the_audit_log_refuses_edits_and_notices_forgery(vigil):
    with pytest.raises(sqlite3.DatabaseError):
        vigil.store.db.execute("UPDATE audit SET actor='nobody' WHERE seq=1")
    assert vigil.store.verify_audit()["intact"]
    vigil.store.db.execute("DROP TRIGGER audit_no_update")
    vigil.store.db.execute("UPDATE audit SET actor='nobody' WHERE seq=2")
    assert vigil.store.verify_audit() == dict(intact=False, broken_at=2)


def test_the_webhook_is_signed_and_failures_are_recorded():
    seen = []

    def answer(req):
        seen.append(req)
        return httpx.Response(200 if len(seen) == 1 else 500)
    v = build(settings(connector="webhook", webhook_url="https://soar.example/hook", webhook_secret="s3cret"))
    v.analyse()
    v.responder.http = httpx.Client(transport=httpx.MockTransport(answer))
    a, b = v.store.actions(by_rule(v, "mfa_fatigue")["id"])[:2]
    assert v.responder.approve(a["id"], "varoon", a["payload_hash"])["status"] == "executed"
    want = hmac.new(b"s3cret", seen[0].content, hashlib.sha256).hexdigest()
    assert seen[0].headers["x-vigil-signature"] == f"sha256={want}"
    assert v.responder.approve(b["id"], "varoon", b["payload_hash"])["status"] == "failed"
