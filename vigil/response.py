"""Containment, and the gate in front of it.

The path to running anything is: propose -> a named human approves this exact payload -> execute.
Agents can only reach `propose`. `execute` re-checks everything from the database, so a changed action, a missing
approval, or a protected target stops here even if every layer above it fails.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time

import httpx

from .config import Settings
from .context import Context
from .dataset import Dataset
from .store import Store

ACTIONS = {
    "block_ip": dict(label="Block address at the firewall", target="external_ip", impact="low",
                     does="Drops all traffic from {t} at the internet firewall.", undo="Remove {t} from the block list.",
                     preview="nft add element inet filter blocked_in {{ {t} }}"),
    "block_destination": dict(label="Block outgoing traffic to address", target="external_ip", impact="low",
                              does="Stops every internal device from connecting to {t}.", undo="Remove {t} from the outgoing block list.",
                              preview="nft add element inet filter blocked_out {{ {t} }}"),
    "isolate_host": dict(label="Isolate device from the network", target="host", impact="high",
                         does="Cuts {t} off from everything except the security team's tools. Its user cannot work until it is released.",
                         undo="Release {t} from isolation.", preview="edr isolate --host {t}"),
    "revoke_sessions": dict(label="Sign user out everywhere", target="user", impact="medium",
                            does="Ends every active session for {t}, including the attacker's. The user must sign in again.",
                            undo="Nothing to undo; {t} signs in again.", preview="idp sessions revoke --user {t}", reversible=False),
    "reset_password": dict(label="Force a password reset", target="user", impact="medium",
                           does="Makes the current password for {t} stop working. IT must confirm identity before setting a new one.",
                           undo="Cannot be undone; {t} sets a new password.", preview="idp password expire --user {t}", reversible=False),
    "disable_account": dict(label="Disable account", target="user", impact="high",
                            does="Locks {t} out of all company systems.", undo="Enable the account {t} again.", preview="idp user disable --user {t}"),
}
SAFE_TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,63}$")


class Refused(Exception):
    """A policy stopped the action. The message is safe to show to the analyst."""


def payload_hash(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Responder:
    def __init__(self, settings: Settings, ctx: Context, store: Store, client: httpx.Client | None = None):
        self.s, self.ctx, self.store = settings, ctx, store
        self.http = client or httpx.Client(timeout=15)

    # -- policy ----------------------------------------------------------------
    def check(self, kind: str, target: str, incident: dict) -> str:
        """Return the normalised target, or raise Refused."""
        spec = ACTIONS.get(kind)
        if not spec:
            raise Refused(f"{kind!r} is not an action this system can take.")
        target = str(target).strip()
        if not SAFE_TARGET.match(target):
            raise Refused("The target contains characters that are not allowed.")
        if spec["target"] == "host":
            h = self.ctx.host(target)
            if not h:
                raise Refused(f"{target} is not in the asset inventory.")
            target, known = h["name"], {h["ip"], h["name"]}
        elif spec["target"] == "user":
            if not self.ctx.user(target):
                raise Refused(f"{target} is not a known user.")
            target, known = self.ctx.user(target)["name"], {self.ctx.user(target)["name"]}
        else:
            if self.ctx.is_internal(target) or not re.match(r"^[0-9a-fA-F.:]+$", target):
                raise Refused(f"{target} is not an external address.")
            if any(k["value"] == target for k in self.ctx.known_good):
                raise Refused(f"{target} is an approved company service.")
            known = {target}
        if self.ctx.is_protected(target):
            raise Refused(f"{target} is protected. Containment there must be done by hand.")
        if not known & {v for vs in incident["entities"].values() for v in vs}:
            raise Refused(f"{target} does not appear in this incident's evidence.")
        return target

    def impact(self, kind: str, target: str, ds: Dataset) -> str:
        """What legitimate work this could interrupt, measured from the logs."""
        spec = ACTIONS[kind]["target"]
        evs = ds.about(target)
        if spec == "external_ip":
            hosts = {e.src_ip for e in evs if e.kind == "flow" and e.dst_ip == target}
            users = {e.user for e in evs if e.kind == "login" and e.outcome == "success" and e.action != "mfa"}
            if kind == "block_destination":
                return f"{len(hosts)} internal device{'s have' if len(hosts) != 1 else ' has'} contacted this address in the logs."
            return f"The only successful logins from it: {', '.join(sorted(users))}." if users else "No one has ever logged in successfully from this address."
        if spec == "host":
            h = self.ctx.host(target)
            return f"{h['role']}" + (f" used by {h['owner']}" if h.get("owner") else "") + f". Importance: {h['criticality']}."
        apps = sorted({e.app for e in evs if e.app})
        return f"Uses {', '.join(apps[:5])}." if apps else "No application use in the logs."

    # -- lifecycle -------------------------------------------------------------
    def propose(self, incident: dict, kind: str, target: str, reason: str, by: str, ds: Dataset) -> dict:
        target = self.check(kind, target, incident)
        payload = dict(incident=incident["id"], action=kind, target=target)
        aid = "ACT-" + payload_hash(payload)[:6].upper()
        spec = ACTIONS[kind]
        meta = dict(label=spec["label"], reason=reason[:600], impact_level=spec["impact"], impact=self.impact(kind, target, ds),
                    does=spec["does"].format(t=target), undo=spec["undo"].format(t=target), preview=spec["preview"].format(t=target),
                    reversible=spec.get("reversible", True), proposed_by=by)
        if self.store.add_action(aid, incident["id"], payload, payload_hash(payload), meta):
            self.store.audit(by, "action proposed", dict(action=aid, what=kind, target=target, incident=incident["id"]))
        return self.store.action(aid)

    def approve(self, aid: str, analyst: str, seen_hash: str, note: str = "") -> dict:
        """Approve, then run. `seen_hash` is the payload the analyst was looking at, so they approve that and nothing else."""
        a = self._get(aid)
        if a["status"] != "proposed":
            raise Refused(f"This action is already {a['status']}.")
        if not hmac.compare_digest(seen_hash or "", a["payload_hash"]):
            raise Refused("The action changed since you opened it. Read it again before approving.")
        self.store.approve(aid, analyst, a["payload_hash"], note[:600])
        self.store.audit(analyst, "action approved", dict(action=aid, payload_hash=a["payload_hash"], note=note[:600]))
        return self.execute(aid)

    def reject(self, aid: str, analyst: str, reason: str) -> dict:
        a = self._get(aid)
        if a["status"] != "proposed":
            raise Refused(f"This action is already {a['status']}.")
        if not reason.strip():
            raise Refused("Give a reason, so the next analyst knows why.")
        if not self.store.set_status(aid, "proposed", "rejected", dict(decided_by=analyst, decision_note=reason[:600])):
            raise Refused("Someone else decided this action first.")
        self.store.audit(analyst, "action rejected", dict(action=aid, reason=reason[:600]))
        return self.store.action(aid)

    def execute(self, aid: str) -> dict:
        a = self._get(aid)
        approval = self.store.approval(aid)
        actual = payload_hash(a["payload"])
        if not approval:
            raise Refused("No human has approved this action.")
        if approval["payload_hash"] != actual or a["payload_hash"] != actual:
            self.store.audit("system", "execution blocked", dict(action=aid, why="payload does not match its approval"))
            raise Refused("The action no longer matches what was approved. Nothing was run.")
        incident = self.store.incident(a["incident_id"])
        if not incident:
            raise Refused("The incident for this action is gone.")
        self.check(a["payload"]["action"], a["payload"]["target"], incident)
        # Claim the row first: two clicks, or two analysts, must not run it twice.
        if not self.store.set_status(aid, "proposed", "running", dict(decided_by=approval["analyst"], decision_note=approval["note"])):
            raise Refused("This action has already been handled.")
        return self._run(aid, a["payload"], "executed", "action executed")

    def undo(self, aid: str, analyst: str) -> dict:
        a = self._get(aid)
        if a["status"] != "executed" or not a["reversible"]:
            raise Refused("Only an executed, reversible action can be undone.")
        if not self.store.set_status(aid, "executed", "running", dict(undone_by=analyst)):
            raise Refused("This action is already being handled.")
        self.store.audit(analyst, "undo requested", dict(action=aid))
        return self._run(aid, a["payload"] | dict(undo=True), "undone", "action undone")

    def _run(self, aid: str, payload: dict, done: str, event: str) -> dict:
        try:
            result = self._connector(aid, payload)
        except Exception as e:  # noqa: BLE001 - any connector failure must land in the audit log
            why = f"{type(e).__name__}: {str(e)[:200]}"
            self.store.set_status(aid, "running", "failed", dict(result=why))
            self.store.audit("system", "action failed", dict(action=aid, error=why))
            return self.store.action(aid)
        self.store.set_status(aid, "running", done, dict(result=result, finished=time.time()))
        self.store.audit("system", event, dict(action=aid, result=result))
        return self.store.action(aid)

    def _connector(self, aid: str, payload: dict) -> str:
        if self.s.connector == "simulate":
            return "Simulated. No real system was changed."
        if self.s.connector == "webhook":
            if not self.s.webhook_url or not self.s.webhook_secret:
                raise ValueError("Set VIGIL_WEBHOOK_URL and VIGIL_WEBHOOK_SECRET first")
            body = json.dumps(dict(id=aid, sent=int(time.time()), **payload), sort_keys=True).encode()
            sig = hmac.new(self.s.webhook_secret.encode(), body, hashlib.sha256).hexdigest()
            r = self.http.post(self.s.webhook_url, content=body, headers={"content-type": "application/json", "x-vigil-signature": f"sha256={sig}"})
            r.raise_for_status()
            return f"Sent to your automation, which answered {r.status_code}."
        raise ValueError(f"Unknown connector {self.s.connector!r}")

    def _get(self, aid: str) -> dict:
        a = self.store.action(aid)
        if not a:
            raise Refused("There is no such action.")
        return a
