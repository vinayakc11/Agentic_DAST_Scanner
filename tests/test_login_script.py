from datetime import date, timedelta
from ipaddress import IPv4Network, IPv6Network

import httpx
import pytest

from dast_agent.audit import AuditLog
from dast_agent.config import Auth, Scope
from dast_agent.gateway import Gateway
from dast_agent.login_script import BrowserLogin, _allowed

LOOPBACK = [IPv4Network("127.0.0.0/8"), IPv6Network("::1/128")]


def test_allowed_gate():
    assert _allowed("127.0.0.1", 80, LOOPBACK) is True
    assert _allowed("10.0.0.1", 80, LOOPBACK) is False  # routable, not loopback


async def test_config_accepts_login_script():
    auth = Auth(login_url="http://app.test/login", email="t@app.test", password="pw",
                login_script="return 'tok';")
    assert auth.login_script == "return 'tok';"


async def test_browser_login_refuses_non_loopback_target(tmp_path):
    """The browser login must not launch for a target outside allowed_networks."""
    scope = Scope.model_validate({
        "authorization": {"reference": "test", "expires": date.today() + timedelta(days=1)},
        "targets": [{"url": "http://app.test"}],
    })
    audit = AuditLog(tmp_path / "r" / "audit.jsonl")
    gw = Gateway(scope, audit, tmp_path / "STOP", transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    events = []
    bl = BrowserLogin("http://10.0.0.1/", "return 1;", scope.allowed_networks, events.append)
    assert await bl.login(gw) is False
    audit.close()
