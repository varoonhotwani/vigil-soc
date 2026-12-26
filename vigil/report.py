"""Render an incident as Markdown or a printable HTML page.

Log text is attacker-controlled, so it is escaped everywhere and raw lines sit inside fenced or preformatted blocks.
"""
from __future__ import annotations

import html
import re

from .schema import TECHNIQUES, iso
from .store import Store


def _md(text) -> str:
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", str(text)).replace("\n", " ")


def _cited(inc: dict) -> list[str]:
    ids: dict[str, None] = {}
    for f in inc["report"]["story"]:
        ids.update(dict.fromkeys(f["evidence"][:4]))
    return list(ids)


def _facts(inc: dict, store: Store):
    prefixes = {f["prefix"]: f for f in store.files()}
    events = {e.id: e for e in store.events() if e.id in set(_cited(inc))}
    files = [prefixes[p] for p in dict.fromkeys(i.rsplit(":", 1)[0] for i in _cited(inc)) if p in prefixes]
    return events, files, store.actions(inc["id"])


def markdown(inc: dict, store: Store) -> str:
    events, files, actions = _facts(inc, store)
    inv, rep = inc["investigation"], inc["report"]
    out = [f"# {inc['id']}: {_md(inc['title'])}", "",
           f"**Verdict:** {inv['verdict']} ({inv['confidence']}% confidence)  ", f"**Severity:** {inc['severity']}  ",
           f"**Activity:** {iso(inc['first_ts'])} to {iso(inc['last_ts'])} UTC  ",
           f"**Investigated by:** {'fixed playbook' if inv['mode'] == 'playbook' else _md(inv['mode'])}", "",
           "## Summary", "", _md(rep["executive_summary"]), "", f"**Business impact.** {_md(rep['business_impact'])}", ""]
    if inv.get("review_reason"):
        out += [f"> **Needs a person to review.** {_md(inv['review_reason'])}", ""]
    out += ["## What happened", ""]
    for f in rep["story"]:
        first = events.get(f["evidence"][0])
        out.append(f"- **{iso(first.ts) if first else ''}** {_md(f['text'])} [{', '.join(f['evidence'][:4])}{', …' if f.get('total', 0) > 4 else ''}]")
    out += ["", "## ATT&CK techniques", ""] + [f"- {t}: {TECHNIQUES[t][0]} ({TECHNIQUES[t][1]})" for t in inc["techniques"]]
    if inv["intel"]:
        out += ["", "## External addresses", "", "| Address | Rating | Network | Sources |", "|---|---|---|---|"]
        out += [f"| {_md(i['indicator'])} | {i['verdict']} | {_md(i.get('network') or 'unknown')} | {_md('; '.join(s['name'] + ': ' + s.get('detail', '') for s in i['sources']) or 'none')} |" for i in inv["intel"]]
    out += ["", "## Containment", ""]
    for a in actions:
        who = f", {_md(a['decided_by'])}" if a.get("decided_by") else ""
        note = f" Note: {_md(a['decision_note'])}" if a.get("decision_note") else ""
        res = f" {_md(a['result'])}" if a.get("result") else ""
        out.append(f"- **{a['label']}: {_md(a['payload']['target'])}** ({a['status']}{who}). {_md(a['reason'])}{note}{res}")
    if not actions:
        out.append("None proposed.")
    out += ["", "## Next steps", ""] + [f"{n}. {_md(s)}" for n, s in enumerate(rep["next_steps"], 1)]
    if inv["gaps"] or inv.get("unsupported"):
        out += ["", "## What this report cannot show", ""] + [f"- {_md(g)}" for g in inv["gaps"]]
        out += [f"- Claimed without evidence, so left out of the findings: {_md(u)}" for u in inv.get("unsupported", [])]
    out += ["", "## Evidence", "", "Each id is a file and line number.", ""]
    for i in _cited(inc):
        if e := events.get(i):
            fence = "`" * (max((len(m) for m in re.findall(r"`+", e.raw)), default=2) + 1 if "`" in e.raw else 3)
            out += [f"**{i}** ({iso(e.ts)})", "", fence, e.raw, fence, ""]
    out += ["### Source files", "", "| File | Lines | SHA-256 |", "|---|---|---|"] + [f"| {_md(f['name'])} | {f['lines']:,} | `{f['sha256']}` |" for f in files]
    return "\n".join(out) + "\n"


CSS = """body{font:15px/1.55 "Libre Franklin",system-ui,sans-serif;color:#1a1817;max-width:46rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.8rem;line-height:1.1}h2{font-size:1.15rem;margin:2rem 0 .5rem}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #ccc;overflow-wrap:anywhere;vertical-align:top}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f1ef;padding:.6rem;font-size:12px;margin:.25rem 0 1rem}
.k{color:#990f3d;font-weight:700}small{color:#5c5552}li{margin:.35rem 0}@media print{body{margin:0}pre,li,tr{break-inside:avoid}}"""


def html_page(inc: dict, store: Store) -> str:
    events, files, actions = _facts(inc, store)
    inv, rep, e = inc["investigation"], inc["report"], lambda x: html.escape(str(x), quote=True)

    def items(rows, tag="ul"):
        return f"<{tag}>" + "".join(f"<li>{r}</li>" for r in rows) + f"</{tag}>"

    def when(f):
        ev = events.get(f["evidence"][0])
        return e(iso(ev.ts)) if ev else ""
    parts = [f"<h1>{e(inc['title'])}</h1><p><small>{e(inc['id'])}. {e(iso(inc['first_ts']))} to {e(iso(inc['last_ts']))} UTC</small></p>",
             f"<p><span class=k>{e(inv['verdict'].capitalize())}</span>, {inv['confidence']}% confidence. Severity: {e(inc['severity'])}.</p>",
             f"<p>{e(rep['executive_summary'])}</p><p><b>Business impact.</b> {e(rep['business_impact'])}</p>"]
    if inv.get("review_reason"):
        parts.append(f"<p class=k>Needs a person to review. {e(inv['review_reason'])}</p>")
    parts += ["<h2>What happened</h2>", items([f"<b>{when(f)}</b> {e(f['text'])} <small>[{e(', '.join(f['evidence'][:4]))}]</small>" for f in rep["story"]]),
              "<h2>ATT&amp;CK techniques</h2>", items([f"{e(t)}: {e(TECHNIQUES[t][0])}" for t in inc["techniques"]])]
    if inv["intel"]:
        parts.append("<h2>External addresses</h2><table><tr><th>Address<th>Rating<th>Sources</tr>" + "".join(
            f"<tr><td>{e(i['indicator'])}<td>{e(i['verdict'])}<td>{e('; '.join(s['name'] + ': ' + s.get('detail', '') for s in i['sources']) or 'none')}</tr>" for i in inv["intel"]) + "</table>")
    parts += ["<h2>Containment</h2>", items([f"<b>{e(a['label'])}: {e(a['payload']['target'])}</b> ({e(a['status'])}{', ' + e(a['decided_by']) if a.get('decided_by') else ''}). {e(a['reason'])} {e(a.get('decision_note') or '')} {e(a.get('result') or '')}" for a in actions]) if actions else "<p>None proposed.</p>",
              "<h2>Next steps</h2>", items([e(s) for s in rep["next_steps"]], "ol")]
    if inv["gaps"]:
        parts += ["<h2>What this report cannot show</h2>", items([e(g) for g in inv["gaps"]])]
    parts += ["<h2>Evidence</h2>"] + [f"<b>{e(i)}</b> <small>{e(iso(events[i].ts))}</small><pre>{e(events[i].raw)}</pre>" for i in _cited(inc) if i in events]
    parts.append("<h2>Source files</h2><table><tr><th>File<th>SHA-256</tr>" + "".join(f"<tr><td>{e(f['name'])}<td>{e(f['sha256'])}</tr>" for f in files) + "</table>")
    return f"<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'><title>{e(inc['id'])}</title><style>{CSS}</style><body>{''.join(parts)}</body></html>"
