import pytest

from vigil.config import Analyst, Settings
from vigil.pipeline import Vigil
from vigil.simulate import Sim
from vigil.store import Store

APPROVER, VIEWER = "approver-token-1234567890", "viewer-token-1234567890"


def settings(**kw) -> Settings:
    return Settings(analysts={APPROVER: Analyst("varoon", "approver"), VIEWER: Analyst("guest", "viewer")}, **kw)


def build(s: Settings | None = None) -> Vigil:
    v = Vigil(s or settings(), Store())
    for name, data in Sim().files().items():
        v.ingest(name, data)
    return v


@pytest.fixture()
def vigil():
    v = build()
    v.analyse()
    return v


def by_rule(v, rule):
    return next(i for i in v.store.incidents() if any(a["rule"] == rule for a in i["alerts"]))
