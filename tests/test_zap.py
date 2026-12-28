from dast_agent.config import ZapSettings
from dast_agent.zap import ZapScanner, available


def test_available_false_when_no_daemon():
    # An unlikely port with a tiny implicit timeout: no daemon -> not available.
    assert available(ZapSettings(port=1)) is False


def test_alert_mapping_to_finding():
    events = []
    zap = ZapScanner(ZapSettings(), events.append)
    zap._record({
        "alert": "SQL Injection", "risk": "High", "confidence": "Confirmed",
        "url": "http://localhost:3000/rest/products/search?q=1",
        "param": "q", "evidence": "SQLITE_ERROR", "cweid": "89",
        "description": "SQL injection may be possible. token=secret123",
    })
    zap._record({  # a second instance of the same alert groups together
        "alert": "SQL Injection", "risk": "High", "confidence": "Medium",
        "url": "http://localhost:3000/rest/other?id=2", "param": "id",
        "evidence": "syntax error", "cweid": "89", "description": "x",
    })
    [finding] = zap.summaries()
    assert finding["kind"] == "zap"
    assert finding["name"] == "SQL Injection (CWE-89)"
    assert finding["severity"] == "high"
    assert finding["verified"] is True  # first alert was Confirmed
    assert finding["failed"] == 2 and finding["status"] == "fail"
    assert len(finding["examples"]) == 2
    assert "secret123" not in str(finding)  # evidence/description are redacted


def test_unknown_risk_defaults_to_info():
    zap = ZapScanner(ZapSettings(), lambda _: None)
    zap._record({"alert": "Info thing", "risk": "", "confidence": "Low", "url": "http://x/", "cweid": "-1"})
    [finding] = zap.summaries()
    assert finding["severity"] == "info"
    assert finding["name"] == "Info thing"  # no CWE suffix when cweid is -1
