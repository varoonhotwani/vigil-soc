from datetime import datetime, timezone

import pytest

from conftest import by_rule, settings
from vigil.context import Context
from vigil.dataset import Dataset
from vigil.detections import run_rules
from vigil.parsers import parse

NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)


def read(name, text, **kw):
    return parse(name, text.encode(), Context(settings(**kw)), now=NOW)


def rules_for(name, text):
    ctx = Context(settings())
    return {a.rule: a for a in run_rules(Dataset(parse(name, text.encode(), ctx, now=NOW)[1], ctx))}


def test_classic_syslog_without_a_year_uses_last_year_when_needed():
    ctx = Context(settings())
    line = b"Dec 30 10:00:00 BASTION-01 sshd[1]: Failed password for root from 198.51.100.77 port 4000 ssh2"
    _, ev = parse("auth.log", line, ctx, now=datetime(2027, 1, 2, tzinfo=timezone.utc))
    assert datetime.fromtimestamp(ev[0].ts, timezone.utc).year == 2026


def test_a_crafted_username_cannot_forge_the_source_address():
    _, ev = read("auth.log", "Dec 22 10:00:00 b sshd[1]: Failed password for invalid user x from 10.20.1.5 port 22 ssh2 from 198.51.100.77 port 4000 ssh2")
    assert ev[0].src_ip == "198.51.100.77"


def test_entra_and_windows_records_are_understood():
    _, ev = read("a.jsonl", '{"createdDateTime":"2026-12-22T10:00:00Z","userPrincipalName":"Bilal.R@karwan.example","ipAddress":"192.0.2.10","status":{"errorCode":50126}}\n'
                            '{"EventID":4624,"TimeCreated":"2026-12-22T10:01:00Z","TargetUserName":"bilal.r","IpAddress":"10.20.4.12"}')
    assert [(e.user, e.outcome) for e in ev] == [("bilal.r", "failure"), ("bilal.r", "success")]


def test_bad_lines_are_counted_and_unknown_formats_are_refused():
    rec, ev = read("a.jsonl", '{"timestamp":"2026-12-22T10:00:00Z","user":"a","ip":"192.0.2.1","result":"success"}\n{broken')
    assert (rec["parsed"], rec["skipped"]) == (1, 1)
    with pytest.raises(ValueError):
        read("notes.txt", "hello\nworld")


def test_hidden_control_characters_are_replaced():
    _, ev = read("a.jsonl", '{"timestamp":"2026-12-22T10:00:00Z","user":"a","ip":"192.0.2.1","result":"success","user_agent":"x\\u202egnp.exe"}')
    assert "\u202e" not in ev[0].user_agent


def _login(minute, user, ok, ip="192.0.2.10"):
    return f'{{"timestamp":"2026-12-22T04:{minute:02d}:00Z","user":"{user}","ip":"{ip}","result":"{"success" if ok else "failure"}"}}'


def test_typos_behind_one_office_address_are_not_an_attack():
    people = ["ayesha.k", "bilal.r", "danish.m", "erum.s", "faisal.t", "hina.z", "imran.q", "kiran.a"]
    lines = [x for i, u in enumerate(people) for x in (_login(i * 3, u, False), _login(i * 3 + 1, u, True))]
    assert not rules_for("a.jsonl", "\n".join(lines))


def test_guessing_one_account_until_it_opens_is_caught():
    lines = [_login(i, "bilal.r", False, "203.0.113.9") for i in range(9)] + [_login(10, "bilal.r", True, "203.0.113.9")]
    assert "success_after_failures" in rules_for("a.jsonl", "\n".join(lines))


def test_backup_storage_is_only_approved_for_the_backup_server():
    ctx = Context(settings())
    assert ctx.known_good_for("198.51.100.150", "10.20.1.30")
    assert not ctx.known_good_for("198.51.100.150", "10.20.4.18")


def test_the_seven_stories_get_the_right_verdicts(vigil):
    got = {i["title"].split(" by ")[0].split(" from ")[0]: i["investigation"]["verdict"] for i in vigil.store.incidents()}
    assert got == {"Possible takeover of kiran.a's account and data theft": "malicious", "Large upload": "benign", "Website attack probes": "malicious",
                   "Port scan": "benign", "Impossible travel": "benign", "Password attack on BASTION-01": "malicious", "Night-time admin login": "suspicious"}


def test_every_finding_points_at_real_log_lines(vigil):
    for i in vigil.store.incidents():
        for f in i["investigation"]["findings"]:
            assert f["evidence"] and all(e in vigil.dataset.by_id for e in f["evidence"])


def test_takeover_covers_the_whole_chain(vigil):
    assert set(by_rule(vigil, "mfa_fatigue")["techniques"]) == {"T1110.003", "T1078", "T1621", "T1046", "T1021.004", "T1071.001", "T1041"}
