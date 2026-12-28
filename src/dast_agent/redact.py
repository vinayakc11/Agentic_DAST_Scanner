"""Best-effort removal of secrets before data reaches a log or an LLM."""

import re

import httpx

MASK = "[REDACTED]"
_NAME = (
    r"[\w.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key"
    r"|session[_-]?id|phpsessid|credential)[\w.-]*"
)
_SENSITIVE_NAME = re.compile(rf"^(?:{_NAME}|auth|authorization|cookie|set-cookie|jwt|pwd)$", re.I)
_RULES = [
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*"), MASK),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), MASK),
    (re.compile(r"(?im)^((?:proxy-)?authorization|cookie|set-cookie)(\s*:\s*).+$"), rf"\1\2{MASK}"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}"), rf"\1 {MASK}"),
    # JSON: "password": "value"
    (re.compile(rf'(?i)("{_NAME}"\s*:\s*)(?:"(?:\\.|[^"\\])*"|[\d.]+)'), rf'\1"{MASK}"'),
    # Forms, query strings, headers: password=value / x-api-key: value
    (re.compile(rf"(?i)\b({_NAME})(\s*[=:]\s*)(?![\[\"])[^\s&;,\"'<>]+"), rf"\1\2{MASK}"),
]


def redact(text: str) -> str:
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text


def redact_url(url: str) -> str:
    try:
        parsed = httpx.URL(url)
        params = [(k, MASK if _SENSITIVE_NAME.match(k) else v) for k, v in parsed.params.multi_items()]
        if parsed.userinfo:
            parsed = parsed.copy_with(userinfo=b"")
        base = str(parsed.copy_with(query=None, fragment=None))
    except (httpx.InvalidURL, ValueError, TypeError):
        return redact(url)
    query = "&".join(f"{k}={v}" for k, v in params)
    return redact(base + (f"?{query}" if query else ""))
