"""Agent 3, reporting: turn the finished case into something a manager can read and an auditor can check."""
from __future__ import annotations

import json

from ..llm import LLM, LLMError
from ..tools import Toolbox
from .base import CLAIM, STR, Tracer, arr, ground, obj, run_model

NAME = "Reporting"
SCHEMA = obj(executive_summary=STR, business_impact=STR, story=arr(CLAIM), next_steps=arr(STR))
PROMPT = """You write the incident report from a finished investigation. Use only the case file you are given; do not add facts.
- executive_summary: three or four sentences for a manager who knows no security terms. Lead with what happened and whether it is over.
- business_impact: what is at risk for the company, and how sure you are.
- story: the events in time order, each citing evidence ids from the case file.
- next_steps: three to six concrete follow-ups that are not containment actions, such as who to call, what to check, or which setting to change."""


def write_report(inc: dict, inv: dict, box: Toolbox, llm: LLM | None, tracer: Tracer) -> dict:
    if llm:
        try:
            case = dict(id=inc["id"], title=inc["title"], severity=inc["severity"], verdict=inv["verdict"], confidence=inv["confidence"],
                        summary=inv["summary"], findings=inv["findings"], gaps=inv["gaps"], proposed_actions=inv["actions"],
                        assets=[box.ctx.describe(v) for v in [*inc["entities"].get("user", [])[:4], *inc["entities"].get("ip", [])[:6]]])
            raw = run_model(llm, NAME, tracer, PROMPT, "Case file:\n" + json.dumps(case, ensure_ascii=False), SCHEMA)
            story, dropped = ground(raw["story"], box)
            tracer.add(NAME, "note", "Wrote the report", f"{len(story)} cited statements" + (f"; {len(dropped)} without evidence were left out" if dropped else ""))
            return dict(executive_summary=str(raw["executive_summary"])[:2000], business_impact=str(raw["business_impact"])[:1200],
                        story=story or inv["findings"], next_steps=[str(s)[:400] for s in raw["next_steps"]][:8], written_by=llm.model)
        except (LLMError, KeyError, TypeError) as e:
            tracer.add(NAME, "warning", "The model could not write the report, so the template was used", str(e)[:200])
    r = _template(inc, inv, box)
    tracer.add(NAME, "note", "Wrote the report", f"{len(r['story'])} statements, each linked to log lines")
    return r


def _template(inc: dict, inv: dict, box: Toolbox) -> dict:
    rules = {a["rule"]: a for a in inc["alerts"]}
    users = [box.ctx.user(u) for u in inc["entities"].get("user", []) if box.ctx.user(u)]
    if inv["verdict"] == "benign":
        head = f"{inv['summary']} The alert was correct to fire, because the same pattern can also mean an attack."
        impact = "None found."
        steps = ["Close the incident.", "Teach the rule about this approved activity, limited to this exact source and destination, so it stays quiet next time."]
    elif inv["verdict"] == "suspicious":
        head = f"{inv['summary']} It needs a person to check before anyone acts."
        impact = "Unknown. " + ("The account can administer the whole company network, so treat it as urgent." if any(u.get("privileged") for u in users) else "Nothing confirmed so far.")
        steps = ["Contact the user on a known phone number and ask about the time and place of the login.", "If they do not recognise it, approve the containment action and reopen this as an account takeover."]
    elif "success_after_failures" in rules:
        who = rules["success_after_failures"]["entities"]["user"][0]
        person = box.ctx.user(who) or {}
        note = f" ({person['note'][0].lower() + person['note'][1:]})" if person.get("note") else ""
        head = f"{inv['summary']} The logs do not show the attacker being removed, so assume they still have access until the actions below are approved."
        impact = f"{who} works in {person.get('department', 'an unknown team')}{note}. " + ("Treat that data as stolen until file access logs show otherwise." if "large_upload" in rules else "No data loss was seen.")
        steps = [f"Call {who} and confirm they did not approve the MFA prompt on purpose.",
                 "Keep the device powered on and unplugged from the network, so its memory can be examined.",
                 "Check file server access logs to list exactly what was read.",
                 "Switch MFA to number matching or security keys, which stops prompt bombing.",
                 "Ask legal and management whether customers, suppliers or a regulator must be told."]
    else:
        head = f"{inv['summary']} The attack did not get in, according to these logs."
        impact = "None found. The systems refused every attempt."
        steps = (["Turn off password login on the SSH jump host and use keys only.", "Limit who can reach the jump host from the internet."] if inc["entities"].get("host")
                 else ["Keep the website and its plugins patched.", "Add a rate limit for addresses that trigger many errors."])
    return dict(executive_summary=head, business_impact=impact, story=inv["findings"], next_steps=steps, written_by="template")
