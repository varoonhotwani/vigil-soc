"""The shared vocabulary: events, alerts, severities, and ATT&CK techniques."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass(slots=True)
class Event:
    """One log line, normalised. The id is the source file and line number, so evidence is always traceable."""
    id: str
    ts: float
    kind: str              # login | ssh | flow | web
    action: str            # signin | mfa | ssh_login | connect | request
    outcome: str           # success | failure | allowed | denied
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    host: str | None = None
    bytes_out: int = 0
    bytes_in: int = 0
    country: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None
    user_agent: str | None = None
    path: str | None = None
    status: int | None = None
    app: str | None = None
    raw: str = ""
    file: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in (None, "", 0) or k in ("id", "ts")}


@dataclass
class Alert:
    rule: str
    name: str
    severity: str
    score: int
    technique: str
    summary: str
    first_ts: float
    last_ts: float
    entities: dict[str, list[str]]
    evidence: list[str]
    metrics: dict = field(default_factory=dict)
    id: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


TECHNIQUES = {
    "T1110.001": ("Password guessing", "Credential access"),
    "T1110.003": ("Password spraying", "Credential access"),
    "T1078": ("Valid accounts", "Initial access"),
    "T1621": ("MFA request generation", "Credential access"),
    "T1046": ("Network service discovery", "Discovery"),
    "T1021.004": ("Remote services: SSH", "Lateral movement"),
    "T1071.001": ("Web protocols (beaconing)", "Command and control"),
    "T1041": ("Exfiltration over C2 channel", "Exfiltration"),
    "T1190": ("Exploit public-facing application", "Initial access"),
    "AML.T0051": ("LLM prompt injection (MITRE ATLAS)", "Defense evasion"),
    "-": ("Statistical anomaly", "Unmapped"),
}
TACTIC_ORDER = ["Initial access", "Credential access", "Discovery", "Lateral movement",
                "Command and control", "Exfiltration", "Defense evasion", "Unmapped"]
SEVERITIES = ["low", "medium", "high", "critical"]


def severity_for(score: float) -> str:
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
