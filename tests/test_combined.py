from dast_agent.combined import CombinedScanner, available
from dast_agent.config import ToolsSettings


def test_available_false_when_binaries_missing(tmp_path):
    s = ToolsSettings(httpx=str(tmp_path / "nope.exe"), katana=str(tmp_path / "nope.exe"),
                      nuclei=str(tmp_path / "nope.exe"))
    assert available(s) is False


def test_param_url_dedup_and_cap():
    sc = CombinedScanner(ToolsSettings(max_param_urls=2), lambda _: None)
    urls = {
        "http://t/a?x=1", "http://t/a?x=2",        # same path+param -> one
        "http://t/b?y=1", "http://t/c?z=1",        # distinct
        "http://t/no-params", "http://t/",         # dropped (no query)
    }
    out = sc._param_urls(urls)
    assert len(out) == 2                            # capped
    assert all("?" in u for u in out)


def test_record_aggregates_with_provenance():
    events = []
    sc = CombinedScanner(ToolsSettings(), events.append)
    sc._record("nuclei", "high", "CSP missing", "http://t/", "no CSP", "high", "desc")
    sc._record("nuclei", "high", "CSP missing", "http://t/a", "no CSP", "high", "desc")
    sc._record("sqlmap", "critical", "SQL injection", "http://t/s?q=1", "Parameter: q", "high", "sqli")
    by_id = {f["id"]: f for f in sc.summaries()}
    assert len(by_id) == 2
    # Findings are labelled with generic stage names, never the underlying tool.
    csp = by_id["scanner-csp-missing"]
    assert csp["kind"] == "tool" and csp["tool"] == "scanner"
    assert csp["failed"] == 2 and len(csp["examples"]) == 2
    sqli = by_id["sqli-sql-injection"]
    assert sqli["severity"] == "critical" and sqli["verified"] is True
    assert sqli["name"] == "SQL injection (sqli)"
    # The tool names must not leak into any user-facing field.
    blob = str(sc.summaries()).lower()
    assert not any(t in blob for t in ("nuclei", "sqlmap", "dalfox", "httpx", "katana", "ffuf"))


def test_header_args():
    sc = CombinedScanner(ToolsSettings(), lambda _: None)
    assert sc._hdr_args({"Authorization": "Bearer x", "Cookie": "a=b"}) == \
        ["-H", "Authorization: Bearer x", "-H", "Cookie: a=b"]
