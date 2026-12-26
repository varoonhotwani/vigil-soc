"""The model path, run against a scripted stand-in for the API. No real model is called."""
import json

import httpx

from conftest import build, by_rule, settings
from vigil.llm import LLM


def claude(respond):
    """A fake Messages API that also enforces the rules the real one has."""
    log = []

    def handler(req):
        body = json.loads(req.content)
        log.append(body)
        assert req.headers["anthropic-version"] == "2026-10-21"
        assert not {"temperature", "top_p", "top_k", "tool_choice"} & set(body)
        assert body["messages"][-1]["role"] == "user"
        for prev, cur in zip(body["messages"], body["messages"][1:]):
            if prev["role"] == "assistant":
                want = [b["id"] for b in prev["content"] if b["type"] == "tool_use"]
                if want:
                    assert [b["tool_use_id"] for b in cur["content"]] == want
        content, stop = respond(body)
        return httpx.Response(200, json=dict(content=content, stop_reason=stop, usage=dict(input_tokens=10, output_tokens=5)))
    s = settings(llm_provider="anthropic", llm_api_key="k")
    v = build(s)
    v.llm = LLM(s, httpx.Client(transport=httpx.MockTransport(handler)))
    return v, log


def text(d):
    return [dict(type="thinking", thinking="", signature="sig"), dict(type="text", text=json.dumps(d))], "end_turn"


def scripted(verdict="benign", evidence=("signins:194",), actions=()):
    def respond(body):
        keys = body["output_config"]["format"]["schema"]["required"]
        if "incidents" in keys:
            return text(dict(incidents=[]))
        if "verdict" in keys:
            if len(body["messages"]) == 1:
                return [dict(type="thinking", thinking="", signature="sig"), dict(type="tool_use", id="t1", name="incident_timeline", input={}),
                        dict(type="tool_use", id="t2", name="run_command", input=dict(cmd="rm -rf /"))], "tool_use"
            return text(dict(verdict=verdict, confidence=99, summary="s", findings=[dict(text="real", evidence=list(evidence)), dict(text="made up", evidence=["auth:999999"])],
                             gaps=[], actions=list(actions)))
        return text(dict(executive_summary="e", business_impact="b", story=[dict(text="invented", evidence=["nope:1"])], next_steps=["n"]))
    return respond


def test_a_misled_model_cannot_dismiss_an_attack():
    v, _ = claude(scripted("benign"))
    v.analyse()
    for rule in ("mfa_fatigue", "instructions_in_logs"):
        inv = by_rule(v, rule)["investigation"]
        assert inv["verdict"] == "suspicious" and inv["confidence"] <= 50 and inv["review_reason"]
    assert by_rule(v, "impossible_travel")  # still present, whatever the model said


def test_claims_without_real_evidence_are_set_aside():
    v, _ = claude(scripted("malicious"))
    v.analyse()
    i = by_rule(v, "mfa_fatigue")
    assert [f["text"] for f in i["investigation"]["findings"]] == ["real"]
    assert i["investigation"]["unsupported"] == ["made up"]
    assert "invented" not in json.dumps(i["report"]["story"])


def test_unknown_tools_return_an_error_and_thinking_goes_back_unchanged():
    v, log = claude(scripted("malicious"))
    v.analyse()
    turn = next(b for b in log if len(b["messages"]) == 3)
    assert turn["messages"][1]["content"][0] == dict(type="thinking", thinking="", signature="sig")
    assert turn["messages"][2]["content"][1]["is_error"] is True


def test_dangerous_proposals_from_a_model_are_refused_by_policy():
    acts = [dict(type="isolate_host", target="DC-01", reason="x"), dict(type="block_ip", target="203.0.113.45", reason="y")]
    v, _ = claude(scripted("malicious", actions=acts))
    v.analyse()
    i = by_rule(v, "mfa_fatigue")
    assert [a["payload"]["target"] for a in v.store.actions(i["id"])] == ["203.0.113.45"]
    assert [r["target"] for r in i["refused_actions"]] == ["DC-01"]


def test_a_broken_model_falls_back_to_the_playbook():
    v, _ = claude(lambda body: ([], "refusal"))
    v.analyse()
    i = by_rule(v, "mfa_fatigue")
    assert (i["investigation"]["verdict"], i["investigation"]["mode"]) == ("malicious", "playbook")


def test_openai_compatible_servers_work():
    def handler(req):
        body = json.loads(req.content)
        sys = body["messages"][0]["content"]
        if '"incidents"' in sys:
            msg = dict(role="assistant", content='```json\n{"incidents": []}\n```')
        elif '"verdict"' in sys and body["messages"][-1]["role"] == "user":
            msg = dict(role="assistant", content=None, reasoning="hidden", tool_calls=[dict(id="c1", type="function", function=dict(name="lookup_intel", arguments='{"ip": "203.0.113.45"}'))])
        elif '"verdict"' in sys:
            assert body["messages"][-1]["role"] == "tool" and "reasoning" not in body["messages"][-2]
            msg = dict(role="assistant", content='<think>{"no": 1}</think>{"verdict":"malicious","confidence":90,"summary":"s","findings":[{"text":"f","evidence":["signins:194"]}],"gaps":[],"actions":[]}')
        else:
            msg = dict(role="assistant", content='{"executive_summary":"e","business_impact":"b","story":[],"next_steps":[]}')
        return httpx.Response(200, json=dict(choices=[dict(message=msg)], usage=dict(total_tokens=9)))
    s = settings(llm_provider="openai", llm_model="local", llm_base_url="http://localhost:11434/v1")
    v = build(s)
    v.llm = LLM(s, httpx.Client(transport=httpx.MockTransport(handler)))
    v.analyse()
    assert by_rule(v, "mfa_fatigue")["investigation"]["mode"] == "local"
