"""Agent 1, threat detection: run the rules and the anomaly model, group alerts into incidents, and say what each might be."""
from __future__ import annotations

import json

from ..anomaly import detect_anomalies
from ..correlate import correlate
from ..dataset import Dataset
from ..detections import run_rules
from ..llm import LLM, LLMError
from .base import STR, Tracer, arr, obj, run_model

NAME = "Threat detection"
SCHEMA = obj(incidents=arr(obj(id=STR, title=STR, hypothesis=STR, questions=arr(STR))))
PROMPT = """You triage incidents built by detection rules. For each one give:
- title: under 9 words, naming the account, device or address. No verdict words such as "confirmed".
- hypothesis: one or two sentences on the most likely explanation, including a harmless one if it is plausible.
- questions: two to four checks that would settle it.
The rules set the severity; you cannot change it."""


def detect(ds: Dataset, llm: LLM | None, tracer: Tracer) -> list[dict]:
    rules, odd = run_rules(ds), detect_anomalies(ds)
    tracer.add(NAME, "note", f"Read {len(ds.events):,} events", f"Rules raised {len(rules)} alerts and the anomaly model raised {len(odd)}.")
    incidents = correlate(rules + odd, ds.ctx)
    tracer.add(NAME, "note", f"Grouped the alerts into {len(incidents)} incidents", "Alerts that share a user, device or address within a day belong together.")
    for inc in incidents:
        inc.update(_template(inc, ds))
    if llm and incidents:
        try:
            brief = [dict(id=i["id"], severity=i["severity"], alerts=[dict(name=a["name"], detail=a["summary"]) for a in i["alerts"]]) for i in incidents[:30]]
            ans = run_model(llm, NAME, tracer, PROMPT, "Incidents to triage:\n" + json.dumps(brief, ensure_ascii=False), SCHEMA)
            by_id = {i["id"]: i for i in incidents}
            for t in ans["incidents"]:
                if inc := by_id.get(t.get("id")):
                    inc.update(title=str(t["title"])[:90], hypothesis=str(t["hypothesis"])[:600], questions=[str(q)[:200] for q in t["questions"][:4]])
        except (LLMError, KeyError, TypeError) as e:
            tracer.add(NAME, "warning", "The model could not triage, so rule-based triage was used", str(e)[:200])
    return incidents


def _template(inc: dict, ds: Dataset) -> dict:
    rules = {a["rule"]: a for a in inc["alerts"]}
    ent = inc["entities"]
    users, ips = ent.get("user", []), ent.get("ip", [])
    inside = next((ds.ctx.host(i)["name"] for i in ips if ds.ctx.host(i)), None)
    outside = next((i for i in ips if not ds.ctx.is_internal(i)), "an unknown address")
    if "success_after_failures" in rules:
        who = rules["success_after_failures"]["entities"]["user"][0]
        stolen = "large_upload" in rules
        return dict(title=f"Possible takeover of {who}'s account" + (" and data theft" if stolen else ""),
                    hypothesis=f"Someone found {who}'s password" + (", got past MFA" if "mfa_fatigue" in rules else "")
                    + (f", moved onto {inside}" if inside else "") + (" and sent data out." if stolen else "."),
                    questions=["Did the account's owner make these logins?", "Which systems were reached afterwards?", "What left the network?"])
    if "web_probing" in rules or "instructions_in_logs" in rules:
        return dict(title=f"Website attack probes from {outside}", hypothesis="An automated tool is testing the public website for known weaknesses.",
                    questions=["Did any request succeed?", "Did the same address touch anything else?"])
    if a := rules.get("large_upload"):
        return dict(title=f"Large upload from {inside}", hypothesis="Either stolen data is leaving, or this is a backup or sync job.",
                    questions=["Is the destination an approved service?", "Does it happen on a schedule?", "Is the device behaving oddly in other ways?"])
    if a := rules.get("password_guessing") or rules.get("password_spray"):
        host = (a["entities"].get("host") or ["company accounts"])[0]
        return dict(title=f"Password attack on {host}", hypothesis=f"{a['entities']['ip'][0]} is guessing passwords automatically.",
                    questions=["Did any guess succeed?", "Is the address known for this?"])
    if "port_scan" in rules:
        return dict(title=f"Port scan from {inside or outside}", hypothesis="Either an intruder is mapping the network, or this is an authorised scanner.",
                    questions=["Is this device an approved scanner?", "Did anything unusual happen on it beforehand?"])
    if "impossible_travel" in rules:
        return dict(title=f"Impossible travel by {users[0]}", hypothesis="Either the account is shared or stolen, or the second address is a VPN.",
                    questions=["Who runs the second address?", "Did MFA succeed?"])
    if "unusual_admin_login" in rules:
        return dict(title=f"Night-time admin login by {users[0]}", hypothesis="Either the administrator was working late while away, or someone else has the account.",
                    questions=["Was MFA approved?", "What did the session do next?", "Can the administrator confirm it?"])
    a = inc["alerts"][0]
    return dict(title=f"{a['name']}: {(users or [inside] or ips)[0]}", hypothesis=a["summary"], questions=["Is there a normal explanation?"])
