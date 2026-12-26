"""Agent 2, investigation: gather evidence with read-only tools, weigh it, and reach a verdict.

With a model configured, the model chooses the tools. Without one, a playbook runs the same tools in a fixed order.
Both produce the same structure, and both pass through the same checks at the end.
"""
from __future__ import annotations

import json
import time

from ..llm import LLM, LLMError
from ..response import ACTIONS
from ..schema import severity_for
from ..tools import TOOL_SPECS, Toolbox
from .base import CLAIM, STR, Tracer, arr, ground, obj, run_model, summarise

NAME = "Investigation"
VERDICTS = ["malicious", "suspicious", "benign"]
SCHEMA = obj(verdict=dict(type="string", enum=VERDICTS), confidence=dict(type="integer"), summary=STR, findings=arr(CLAIM), gaps=arr(STR),
             actions=arr(obj(type=dict(type="string", enum=list(ACTIONS)), target=STR, reason=STR)))
PROMPT = """You investigate one incident. Work like a careful junior analyst: form a view, then try to disprove it.
Start with incident_timeline. Check every external address with lookup_intel and every internal device and user with asset_context: an approved service or scheduled job often explains an alarming alert. Look at what happened before and after.
Verdicts: malicious (the evidence shows an attack, even a failed one), suspicious (cannot be settled from these logs), benign (a specific harmless explanation fits every alert). Missing evidence is never a reason to say benign.
- confidence: 0 to 100.
- summary: two or three sentences.
- findings: in time order, one fact each.
- gaps: what these logs cannot show.
- actions: only what the evidence justifies, smallest effect first. The target is one external IP, one username, or one device name from this incident. Give none for a benign verdict."""


def investigate(inc: dict, box: Toolbox, llm: LLM | None, tracer: Tracer, max_steps: int = 12) -> dict:
    result = None
    if llm:
        try:
            prompt = (f"Incident {inc['id']}: {inc['title']}\nSeverity set by rules: {inc['severity']}\nHypothesis from triage: {inc['hypothesis']}\n"
                      f"Questions: {json.dumps(inc['questions'])}\nEntities: {json.dumps(inc['entities'])}")
            raw = run_model(llm, NAME, tracer, PROMPT, prompt, SCHEMA, box, TOOL_SPECS, max_steps)
            result = _from_model(raw, box)
            result["mode"] = llm.model
        except (LLMError, KeyError, TypeError, ValueError) as e:
            tracer.add(NAME, "warning", "The model failed, so the playbook took over", str(e)[:200])
    if result is None:
        result = Playbook(inc, box, tracer).run()
    result = _guard(result, inc, box, tracer)
    tracer.add(NAME, "decision", f"Verdict: {result['verdict']}", f"Confidence {result['confidence']}%. {result['summary']}")
    return result


def _from_model(raw: dict, box: Toolbox) -> dict:
    good, unsupported = ground(raw["findings"], box)
    actions = [dict(type=str(a["type"]), target=str(a["target"]), reason=str(a["reason"])) for a in raw["actions"] if isinstance(a, dict)]
    return dict(verdict=raw["verdict"] if raw["verdict"] in VERDICTS else "suspicious", confidence=max(0, min(100, int(raw["confidence"]))),
                summary=str(raw["summary"])[:1200], findings=good, unsupported=unsupported, gaps=[str(g)[:400] for g in raw["gaps"]][:8], actions=actions[:8],
                intel=[box.intel.lookup(ip) for ip in _external(box)])


def _external(box: Toolbox) -> list[str]:
    return [ip for ip in box.incident["entities"].get("ip", []) if not box.ctx.is_internal(ip)]


def _guard(r: dict, inc: dict, box: Toolbox, tracer: Tracer) -> dict:
    """Limits on what any investigator may conclude. They matter most when a model has been misled by hostile log text."""
    rules = {a["rule"] for a in inc["alerts"]}
    r["review_reason"] = ""
    if r["verdict"] == "benign":
        hostile = any(i["verdict"] == "malicious" for i in r["intel"])
        if rules & {"success_after_failures", "instructions_in_logs", "mfa_fatigue"} or hostile:
            r["review_reason"] = "The investigator called this benign, but the evidence includes signs that only a person may dismiss."
        elif inc["score"] >= 60 and not any(box.ctx.known_good_for(v) or any(k.get("only_from") == v for k in box.ctx.known_good)
                                            for v in inc["entities"].get("ip", [])):
            r["review_reason"] = "The investigator called this benign without an approved service to explain it."
        if r["review_reason"]:
            r.update(verdict="suspicious", confidence=min(r["confidence"], 50))
            tracer.add(NAME, "warning", "Benign verdict not accepted", r["review_reason"])
        else:
            r["actions"] = []
    elif r["verdict"] == "malicious" and not r["findings"]:
        r.update(verdict="suspicious", confidence=min(r["confidence"], 40), review_reason="The verdict had no evidence behind it.")
    return r


class Playbook:
    """The fixed investigation: same tools, same output, no model needed."""

    def __init__(self, inc: dict, box: Toolbox, tracer: Tracer):
        self.inc, self.box, self.tr = inc, box, tracer
        self.findings: list[tuple[float, dict]] = []
        self.actions: dict[tuple, dict] = {}
        self.gaps: list[str] = []
        self.score, self.explained = 0, 0
        self.intel: dict[str, dict] = {}

    def call(self, why: str, name: str, **args) -> dict:
        t0 = time.time()
        out = self.box.run(name, args)
        self.tr.add(NAME, "tool", name, summarise(name, out), args=args, why=why, ms=round((time.time() - t0) * 1000))
        return out

    def find(self, text: str, evidence: list[str], weight: int = 0) -> None:
        evidence = [e for e in evidence if e in self.box.ds.by_id]
        self.score += weight
        if evidence:
            self.findings.append((self.box.ds.by_id[evidence[0]].ts, dict(text=text, evidence=evidence[:12], total=len(evidence))))

    def act(self, kind: str, target: str, reason: str) -> None:
        self.actions.setdefault((kind, target), dict(type=kind, target=target, reason=reason))

    def run(self) -> dict:
        self.call("See the alerts in order", "incident_timeline")
        for ip in _external(self.box):
            r = self.intel[ip] = self.call("Is this address known to be hostile?", "lookup_intel", ip=ip)
            self.score += {"malicious": 25, "suspicious": 12}.get(r["verdict"], 0)
        for v in [*(i for i in self.inc["entities"].get("ip", []) if self.box.ctx.is_internal(i)), *self.inc["entities"].get("user", [])][:6]:
            if len(self.inc["entities"].get("user", [])) <= 3 or self.box.ctx.is_internal(v) or v in self._victims():
                self.call("What is this, and who owns it?", "asset_context", value=v)
        for a in sorted(self.inc["alerts"], key=lambda a: a["first_ts"]):
            getattr(self, f"on_{a['rule']}", self.on_other)(a)
        self.findings.sort(key=lambda f: f[0])
        return self.conclude()

    def _victims(self) -> set[str]:
        return {u for a in self.inc["alerts"] if a["rule"] in ("success_after_failures", "mfa_fatigue") for u in a["entities"].get("user", [])}

    def _known_bad(self, ip: str) -> str:
        r = self.intel.get(ip, {})
        tags = ", ".join(s["detail"] for s in r.get("sources", []) if s.get("detail"))
        return f" Threat intelligence lists it ({tags})." if r.get("verdict") in ("malicious", "suspicious") and tags else ""

    # -- one method per rule -----------------------------------------------------
    def on_password_spray(self, a):
        ip = a["entities"]["ip"][0]
        ok = self.call("Did any login from this address work?", "search_events", entity=ip, outcome="success", limit=10)
        self.find(a["summary"] + self._known_bad(ip), a["evidence"], 45 if a["metrics"]["failures"] >= 50 else 30)
        self.act("block_ip", ip, "It is the source of the password attack.")
        if not ok["total"]:
            self.gaps.append(f"No login from {ip} succeeded in these logs. Systems that do not send logs here were not checked.")

    on_password_guessing = on_password_spray

    def on_success_after_failures(self, a):
        user, ip = a["entities"]["user"][0], a["entities"]["ip"][0]
        self.call("What is normal for this account?", "entity_profile", entity=user)
        self.find(a["summary"] + " The attacker had the right password.", a["evidence"], 40)
        self.act("revoke_sessions", user, "The attacker holds a live session.")
        self.act("reset_password", user, "The attacker knows the current password.")
        self.gaps.append(f"{user} has not been asked whether they made these logins.")

    def on_mfa_fatigue(self, a):
        self.find(a["summary"] + (" That approval let the attacker in." if a["metrics"]["approved"] else ""), a["evidence"], 30 if a["metrics"]["approved"] else 20)

    def on_impossible_travel(self, a):
        ip, user = a["entities"]["ip"][0], a["entities"]["user"][0]
        good = self.box.ctx.known_good_for(ip)
        if good and good.get("covers") == "login":
            self.find(f"The second login came through {ip}, listed as: {good['label']}. The user did not travel.", a["evidence"], -60)
            self.explained += 1
        else:
            self.find(a["summary"] + " One person cannot do that.", a["evidence"], 20)

    def on_unusual_admin_login(self, a):
        user, ip = a["entities"]["user"][0], a["entities"]["ip"][0]
        self.call("When and where does this administrator usually log in?", "entity_profile", entity=user)
        mfa = self.call("Was MFA approved, and what followed?", "search_events", entity=ip, limit=20)
        approved = [e["id"] for e in mfa["events"] if '"type": "mfa"' in e["line"] and '"success"' in e["line"]]
        self.find(a["summary"], a["evidence"], 30)
        if approved:
            self.find("MFA was approved on the first try from the same address, which fits the real owner but does not prove it.", approved, 0)
        self.gaps.append(f"Only {user} can confirm this login. Call them on a known number, not by email or chat.")
        self.act("revoke_sessions", user, "Use this if the administrator cannot confirm the login.")

    def on_new_ssh_path(self, a):
        self.find(a["summary"], a["evidence"], 12)
        for h in a["entities"].get("host", []):
            info = self.call("How important is this server?", "asset_context", value=h).get("host", {})
            if info.get("criticality") in ("high", "critical"):
                self.gaps.append(f"These logs do not show which files were opened on {h} ({info['role'].lower()}).")

    def on_port_scan(self, a):
        src = a["entities"]["ip"][0]
        good = self.box.ctx.known_good_for(src)
        if good and good.get("covers") == "scan":
            self.find(f"{a['summary']} The inventory lists this device as: {good['label']}.", a["evidence"], -60)
            self.explained += 1
            return
        self.find(a["summary"], a["evidence"], 20)
        if h := self.box.ctx.host(src):
            self.act("isolate_host", h["name"], "It is mapping the internal network for an intruder.")

    def on_beaconing(self, a):
        dst = next(i for i in a["entities"]["ip"] if not self.box.ctx.is_internal(i))
        src = next(i for i in a["entities"]["ip"] if self.box.ctx.is_internal(i))
        self.find(a["summary"] + self._known_bad(dst) + " A person does not click that regularly; a program does.", a["evidence"], 20)
        self.act("block_destination", dst, "It is the server controlling the infected device.")
        if h := self.box.ctx.host(src):
            self.act("isolate_host", h["name"], "It is under remote control.")

    def on_large_upload(self, a):
        dst = next(i for i in a["entities"]["ip"] if not self.box.ctx.is_internal(i))
        src = next(i for i in a["entities"]["ip"] if self.box.ctx.is_internal(i))
        self.call("How much does this device normally send?", "entity_profile", entity=src)
        good = self.box.ctx.known_good_for(dst, src)
        if good and good.get("covers") == "transfer":
            regular = a["metrics"]["days"] > 1 and a["metrics"]["same_hour"]
            self.find(f"{a['summary']} The inventory lists the destination as: {good['label']}, approved for this device only."
                      + (" It starts at the same hour every day." if regular else ""), a["evidence"], -60)
            self.explained += 1
            return
        self.find(a["summary"] + self._known_bad(dst), a["evidence"], 25)
        self.act("block_destination", dst, "Data is being sent there.")
        self.gaps.append("The traffic was encrypted, so the logs show how much left but not what it was.")

    def on_web_probing(self, a):
        ip = a["entities"]["ip"][0]
        ok = self.call("Did any request get through?", "search_events", entity=ip, kind="web", outcome="allowed", limit=10)
        self.find(a["summary"] + self._known_bad(ip), a["evidence"], 45)
        self.act("block_ip", ip, "It is attacking the public website.")
        if ok["total"]:
            self.gaps.append(f"{ok['total']} requests from this address got a success response. Check what they returned.")

    def on_instructions_in_logs(self, a):
        self.find(a["summary"], a["evidence"], 25)

    def on_unusual_traffic(self, a):
        self.find(a["summary"], a["evidence"], 5)

    def on_other(self, a):
        self.find(a["summary"], a["evidence"], 15)

    # -- verdict -----------------------------------------------------------------
    def conclude(self) -> dict:
        real = [a for a in self.inc["alerts"] if a["rule"] != "unusual_traffic"]
        logs = {self.box.ds.by_id[i].kind for _, f in self.findings for i in f["evidence"]}
        if self.explained and self.explained == len(real):
            verdict, conf = "benign", min(95, 80 + 5 * len(real))
        elif self.score >= 55:
            verdict, conf = "malicious", min(97, 60 + 7 * len(logs) + 3 * len(self.inc["tactics"]) + (8 if any(i["verdict"] == "malicious" for i in self.intel.values()) else 0))
        else:
            verdict, conf = "suspicious", max(35, min(60, 30 + self.score // 2))
        return dict(verdict=verdict, confidence=conf, summary=self.summary(verdict), findings=[f for _, f in self.findings], unsupported=[],
                    gaps=list(dict.fromkeys(self.gaps)), actions=list(self.actions.values()) if verdict != "benign" else [],
                    intel=list(self.intel.values()), mode="playbook")

    def summary(self, verdict: str) -> str:
        rules = {a["rule"]: a for a in self.inc["alerts"]}
        if verdict == "benign":
            return "Approved company activity explains every alert here. No containment is needed."
        if a := rules.get("success_after_failures"):
            u, ip = a["entities"]["user"][0], a["entities"]["ip"][0]
            s = f"An attacker at {ip} guessed {u}'s password"
            if rules.get("mfa_fatigue", {}).get("metrics", {}).get("approved"):
                s += " and wore them down with MFA prompts until one was approved"
            s += "."
            if up := rules.get("large_upload"):
                s += f" {_gb(up)} GB then left the network from their device."
            return s
        if "web_probing" in rules:
            tail = " It also planted text meant to make an AI analyst dismiss the case." if "instructions_in_logs" in rules else ""
            return ("The public website was probed with known attack patterns and refused every one." if not rules["web_probing"]["metrics"]["succeeded"]
                    else "The public website was probed and some requests got through.") + tail
        if a := rules.get("password_guessing") or rules.get("password_spray"):
            return f"{a['entities']['ip'][0]} made {a['metrics']['failures']:,} failed logins. None succeeded."
        if "unusual_admin_login" in rules:
            return "An administrator account was used at night from a new address. The logs cannot tell whether it was its owner."
        return f"{self.inc['alerts'][0]['summary']} The logs do not settle what caused it."


def _gb(alert: dict) -> str:
    return alert["summary"].split(" sent ")[1].split(" GB")[0]  # reuse the alert's own rounding so the two never disagree


def final_severity(inc: dict, verdict: str) -> str:
    return "low" if verdict == "benign" else inc["severity"] if verdict == "malicious" else severity_for(min(inc["score"], 84))
