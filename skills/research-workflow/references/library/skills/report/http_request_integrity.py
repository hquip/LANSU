"""Offline raw HTTP request integrity validator for vulnerability reports.

Ensures HTTP PoC blocks in report.json contain a real HTTP request line and
Host header, and rejects obvious placeholder/redaction markers ('...', '***',
'<token>', etc.) so reviewers receive directly replayable raw HTTP bytes.
"""
from __future__ import annotations

import re

HTTP_METHODS = {
    'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT',
    'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK',
}
REQUEST_LINE_RE = re.compile(r'^([A-Z]+)\s+(\S+)\s+HTTP/(1\.[01]|2(?:\.0)?|3(?:\.0)?)$')
PLACEHOLDER_RE = re.compile(
    r'(?:\.\.\.|…|\*{3,}|<(?:token|cookie|session|auth|authorization|sign|signature|secret|key|id|password|密文|时间戳|替换|填写)[^>]*>|\[(?:待填写|待补|脱敏|省略|REDACTED|TODO|TBD)[^\]]*\])',
    re.IGNORECASE,
)


def validate_http_request(raw, field_path='poc'):
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f'{field_path}：HTTP 原始请求不能为空')
    text = raw.replace('\r\n', '\n').replace('\r', '\n')
    lines = text.split('\n')
    first = lines[0].strip()
    if first.lower().startswith('curl '):
        raise ValueError(f'{field_path}：报告 PoC 必须为原始 HTTP 请求块，禁止使用 curl 命令')
    match = REQUEST_LINE_RE.match(first)
    if not match or match.group(1) not in HTTP_METHODS:
        raise ValueError(f'{field_path}：首行必须是合法 HTTP 请求行（例如 GET /path HTTP/1.1）')
    if PLACEHOLDER_RE.search(first):
        raise ValueError(f'{field_path}：HTTP 请求行包含占位符或脱敏省略标记，请保留完整原始请求')

    header_lines = []
    for line in lines[1:]:
        if line == '':
            break
        header_lines.append(line)
    has_host = False
    for line in header_lines:
        if ':' not in line:
            raise ValueError(f'{field_path}：HTTP 请求头格式无效（缺少冒号）：{line[:60]}')
        name, val = line.split(':', 1)
        key = name.strip().lower()
        if key == 'host' and val.strip():
            has_host = True
        if key in {'host', 'cookie', 'authorization', 'x-token', 'token', 'x-csrf-token', 'x-auth-token'}:
            if PLACEHOLDER_RE.search(val):
                raise ValueError(f'{field_path}：关键请求头 {name.strip()} 含省略/脱敏占位符，请从原始抓包保留完整值')
    if not has_host:
        raise ValueError(f'{field_path}：HTTP 原始请求缺少 Host 请求头')
    return True


def ensure_http_header_terminator(raw):
    """Ensure header-only HTTP requests end with an explicit blank line (CRLF CRLF / \\n\\n).

    Burp Suite / Yakit require a blank line after the last HTTP header block;
    requests that already contain a header/body separator are preserved verbatim.
    """
    if not isinstance(raw, str) or not raw:
        return raw
    text = raw.replace('\r\n', '\n').replace('\r', '\n')
    lines = text.split('\n')
    # If a blank line already separates headers from a non-empty body, keep as-is.
    blank_idx = next((i for i in range(1, len(lines)) if lines[i] == ''), None)
    if blank_idx is not None and any(line != '' for line in lines[blank_idx + 1:]):
        return text
    # Header-only request: strip trailing empty lines and append exactly one empty terminator line.
    while lines and lines[-1] == '':
        lines.pop()
    return '\n'.join(lines) + '\n\n'
