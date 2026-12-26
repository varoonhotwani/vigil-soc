"""Settings, read from environment variables or a .env file in the working folder."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"


def load_dotenv(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


@dataclass
class Analyst:
    name: str
    role: str  # "viewer" or "approver"


@dataclass
class Settings:
    db_path: str = "vigil.db"
    host: str = "127.0.0.1"
    port: int = 8000
    org_tz: str = "Asia/Karachi"
    log_tz: str = "UTC"
    internal_cidrs: list[str] = field(default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"])
    assets_path: str = str(DATA_DIR / "assets.json")
    # LLM: "none", "anthropic", or "openai" (any OpenAI-compatible server: OpenAI, Groq, Gemini, Ollama...)
    llm_provider: str = "none"
    llm_model: str = ""
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_max_steps: int = 12
    # Threat intelligence keys. Every one is optional.
    abuseipdb_key: str = ""
    otx_key: str = ""
    virustotal_key: str = ""
    # Response: "simulate" records what would happen; "webhook" posts signed JSON to your own automation.
    connector: str = "simulate"
    webhook_url: str = ""
    webhook_secret: str = ""
    max_upload_mb: int = 25
    analysts: dict[str, Analyst] = field(default_factory=dict)  # token -> analyst
    generated_token: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        e = os.environ.get
        s = cls(
            db_path=e("VIGIL_DB", "vigil.db"),
            host=e("VIGIL_HOST", "127.0.0.1"),
            port=int(e("VIGIL_PORT", "8000")),
            org_tz=e("VIGIL_ORG_TZ", "Asia/Karachi"),
            log_tz=e("VIGIL_LOG_TZ", "UTC"),
            assets_path=e("VIGIL_ASSETS", str(DATA_DIR / "assets.json")),
            llm_provider=e("VIGIL_LLM_PROVIDER", "none").lower(),
            llm_model=e("VIGIL_LLM_MODEL", ""),
            llm_api_key=e("VIGIL_LLM_API_KEY", ""),
            llm_base_url=e("VIGIL_LLM_BASE_URL", ""),
            llm_max_steps=int(e("VIGIL_LLM_MAX_STEPS", "12")),
            abuseipdb_key=e("ABUSEIPDB_API_KEY", ""),
            otx_key=e("OTX_API_KEY", ""),
            virustotal_key=e("VIRUSTOTAL_API_KEY", ""),
            connector=e("VIGIL_CONNECTOR", "simulate").lower(),
            webhook_url=e("VIGIL_WEBHOOK_URL", ""),
            webhook_secret=e("VIGIL_WEBHOOK_SECRET", ""),
            max_upload_mb=int(e("VIGIL_MAX_UPLOAD_MB", "25")),
        )
        if e("VIGIL_INTERNAL_CIDRS"):
            s.internal_cidrs = [c.strip() for c in e("VIGIL_INTERNAL_CIDRS").split(",") if c.strip()]
        # VIGIL_ANALYSTS="varoon:long-token:approver,guest:other-token:viewer"
        for item in filter(None, (x.strip() for x in e("VIGIL_ANALYSTS", "").split(","))):
            name, token, role = item.split(":")
            if role not in ("viewer", "approver"):
                raise ValueError(f"Unknown role {role!r} for analyst {name!r}")
            if len(token) < 16:
                raise ValueError(f"The token for analyst {name!r} must be at least 16 characters")
            s.analysts[token] = Analyst(name, role)
        if not s.analysts:
            s.generated_token = secrets.token_urlsafe(18)
            s.analysts[s.generated_token] = Analyst("local-analyst", "approver")
        return s
