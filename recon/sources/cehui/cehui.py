"""增强测绘引擎 MCP server (stdio)。

直连引擎：FOFA / Quake / Hunter / ZoomEye / Shodan / 0.zone(zerozone) / Censys / DayDayMap
bdziyi.com 蹭数据：bdziyi_fofa（FOFA 代理）/ bdziyi_ze（ZoomEye 代理）/ bdziyi_icp（工信部备案）
统一出口：cehui_search 一次 fan-out 所有已配引擎，去重合并。

Key 来源：环境变量 / 同目录 .env（见 .env.example）。
多 key 引擎（fofa/quake/hunter/zerozone）会话内记住限流 key，自动切下一个。
移植自 F:/111/cursor/agent_ai/agent_ai/information-gathering（Go 实现），与 cehui 合并。
"""

from __future__ import annotations

import asyncio
import base64
import os
import uuid
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

if not os.getenv("LANSU_MCP_ENV_FILE"):
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

mcp = FastMCP("cehui")

UA = "cehui-mcp/1.0"
BD_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
# 海外引擎走代理（对应 Go 端 defaultNoProxy 的反集）；置空 CEHUI_PROXY 可全直连
PROXY = os.getenv("CEHUI_PROXY", "http://127.0.0.1:7897").strip()
OVERSEAS = {"shodan", "censys"}

FOFA_API = "https://fofa.info/api/v1/search/all"
QUAKE_API = "https://quake.360.net/api/v3/search/quake_service"
HUNTER_API = "https://hunter.qianxin.com/openApi/search"
ZOOMEYE_API = "https://api.zoomeye.org/host/search"
SHODAN_API = "https://api.shodan.io/shodan/host/search"
ZEROZONE_API = "https://0.zone/api/data/"
CENSYS_API = "https://search.censys.io/api/v2/certificates/search"
DAYDAYMAP_API = "https://www.daydaymap.com/api/v1/raymap/search/all"
BD_SSYQ_API = "https://bdziyi.com/hygj/ssyq/api.php"
BD_ZE_API = "https://bdziyi.com/hygj/zeyq/search.php"
BD_ICP_QUERY = "https://bdziyi.com/icp/php/pyicp_query.php"
BD_ICP_POLL = "https://bdziyi.com/icp/php/pyicp_poll.php"

# 会话内已限流/失效的 key：{engine: {key, ...}}
_exhausted: dict[str, set[str]] = {}


# ---------------------------------------------------------------- 配置加载

def _env_list(name: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


def _keys(env_name: str) -> list[str]:
    """从环境变量 / .env 读逗号分隔的 key 列表。"""
    return _env_list(env_name)


def _live_keys(engine: str, keys: list[str]) -> list[str]:
    dead = _exhausted.setdefault(engine, set())
    return [k for k in keys if k not in dead] + [k for k in keys if k in dead]


def _bdziyi_cookie() -> str:
    """bdziyi.com 登录 Cookie（三变体共用）：BDZIYI_COOKIE。"""
    return os.getenv("BDZIYI_COOKIE", "").strip()


def _censys_auth() -> tuple[str, str]:
    return os.getenv("CENSYS_API_ID", "").strip(), os.getenv("CENSYS_API_SECRET", "").strip()


def _fofa_accounts() -> list[tuple[str, str, str]]:
    """[(label, email, key)]：cehui 三账号在前，FOFA_KEYS（key-only 池）殿后。"""
    accs: list[tuple[str, str, str]] = [
        ("primary", os.getenv("FOFA_EMAIL", "").strip(),
         os.getenv("FOFA_KEY", "").strip() or os.getenv("FOFA_API_KEY", "").strip()),
        ("backup", os.getenv("FOFA_EMAIL_BACKUP", "").strip(),
         os.getenv("FOFA_KEY_BACKUP", "").strip() or os.getenv("FOFA_API_KEY_BACKUP", "").strip()),
        ("backup2", os.getenv("FOFA_EMAIL_BACKUP2", "").strip(),
         os.getenv("FOFA_KEY_BACKUP2", "").strip() or os.getenv("FOFA_API_KEY_BACKUP2", "").strip()),
    ]
    accs = [a for a in accs if a[2]]
    for i, k in enumerate(_keys("FOFA_KEYS")):
        accs.append((f"key_only{i + 1}", "", k))
    dead = _exhausted.setdefault("fofa", set())
    return [a for a in accs if a[0] not in dead] + [a for a in accs if a[0] in dead]


# ---------------------------------------------------------------- 工具函数

def _client(overseas: bool = False, timeout: float = 30.0) -> httpx.AsyncClient:
    kw: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": True,
        "headers": {"User-Agent": UA, "Accept": "application/json"},
    }
    if overseas and PROXY:
        try:
            return httpx.AsyncClient(proxy=PROXY, **kw)
        except TypeError:  # httpx<0.26
            kw["proxies"] = PROXY
    return httpx.AsyncClient(**kw)


def _quota(status: int, msg: str) -> bool:
    if status in (401, 403, 429):
        return True
    m = (msg or "").lower()
    return any(
        s in m
        for s in ("quota", "rate", "too many", "积分", "额度", "上限", "q3005",
                  "820041", "fpoint", "请求频繁", "访问频率")
    )


def _asset(host: str = "", ip: str = "", port: int = 0, title: str = "",
           url: str = "", source: str = "", **extra: Any) -> dict[str, Any]:
    a = {"host": host, "ip": ip, "port": port, "title": title, "url": url, "source": source}
    a.update({k: v for k, v in extra.items() if v not in ("", None, 0)})
    return a


def _ok(engine: str, query: str, assets: list[dict[str, Any]], **meta: Any) -> dict[str, Any]:
    lines = [
        f"{a.get('host') or '-'} | {a.get('ip') or '-'} | {a.get('port') or '-'} | {a.get('title') or '-'}"
        for a in assets
    ]
    out: dict[str, Any] = {
        "engine": engine,
        "query": query,
        "count": len(assets),
        "assets": assets,
        "text": "\n".join(lines),
    }
    out.update(meta)
    return out


def _err(engine: str, query: str, msg: str, **meta: Any) -> dict[str, Any]:
    return {"engine": engine, "query": query, "error": msg, **meta}


def _clamp(size: int, lo: int = 1, hi: int = 1000) -> int:
    try:
        return max(lo, min(int(size), hi))
    except Exception:
        return 100


async def _json(r: httpx.Response) -> dict[str, Any]:
    try:
        data = r.json()
        return data if isinstance(data, dict) else {"_raw": data}
    except Exception:
        return {"_text": r.text[:500]}


# ---------------------------------------------------------------- 引擎实现

async def _fofa(query: str, size: int = 100) -> dict[str, Any]:
    engine = "fofa"
    accounts = _fofa_accounts()
    if not accounts:
        return _err(engine, query, "未配置 FOFA key（FOFA_KEY / FOFA_KEYS）")
    size = _clamp(size)
    fields = "host,ip,port,title,domain,country,as_org,server,protocol"
    last = "未知错误"
    async with _client() as c:
        for label, email, key in accounts:
            params: dict[str, Any] = {
                "key": key,
                "qbase64": base64.b64encode(query.encode()).decode(),
                "size": size,
                "fields": fields,
            }
            if email:
                params["email"] = email
            try:
                r = await c.get(FOFA_API, params=params)
                data = await _json(r)
            except Exception as e:
                last = f"请求异常: {e}"
                continue
            msg = str(data.get("errmsg") or data.get("message") or "")
            if r.status_code != 200 or data.get("error") is True:
                if "[-9]" in msg:
                    return _err(engine, query, f"FOFA 语法错误: {msg}", account=label)
                if _quota(r.status_code, msg):
                    _exhausted[engine].add(label)
                    last = f"限流/配额: {msg or r.status_code}"
                    continue
                # key 无效（[-700] 账号无效等）也换下一个；其余错误同样试遍所有账号后报最后一条
                if any(x in msg for x in ("[-700]", "[-1]", "[-3]", "无效", "不正确", "unauthorized")):
                    _exhausted[engine].add(label)
                last = f"{msg or r.status_code}"
                continue
            rows = data.get("results") or []
            assets = []
            for row in rows:
                if not isinstance(row, list) or len(row) < 9:
                    continue
                port = 0
                try:
                    port = int(row[2])
                except Exception:
                    pass
                assets.append(_asset(
                    host=str(row[0]), ip=str(row[1]), port=port, title=str(row[3]),
                    source=engine, domain=str(row[4]), country=str(row[5]),
                    as_org=str(row[6]), server=str(row[7]), protocol=str(row[8]),
                ))
            return _ok(engine, query, assets, total=data.get("size"), account=label)
    return _err(engine, query, f"所有 FOFA 账号均限流/失败，最后: {last}")


async def _quake(query: str, size: int = 100) -> dict[str, Any]:
    engine = "quake"
    keys = _live_keys(engine, _keys("QUAKE_KEYS"))
    if not keys:
        return _err(engine, query, "未配置 quake key（QUAKE_KEYS）")
    size = _clamp(size, 1, 500)
    last = "未知错误"
    async with _client() as c:
        for key in keys:
            try:
                r = await c.post(
                    QUAKE_API,
                    headers={"X-QuakeToken": key, "Content-Type": "application/json"},
                    json={"query": query, "start": 0, "size": size},
                )
                data = await _json(r)
            except Exception as e:
                last = f"请求异常: {e}"
                continue
            msg = str(data.get("message") or "")
            code = str(data.get("code"))
            if r.status_code != 200 or code != "0":
                if _quota(r.status_code, msg) or _quota(0, code):
                    _exhausted[engine].add(key)
                    last = f"限流/配额: {msg or code}"
                    continue
                return _err(engine, query, f"Quake 错误: {msg or code or r.status_code}")
            assets = []
            for it in data.get("data") or []:
                if not isinstance(it, dict):
                    continue
                svc = it.get("service") or {}
                http_svc = svc.get("http") or {}
                assets.append(_asset(
                    host=str(it.get("domain") or it.get("ip") or ""),
                    ip=str(it.get("ip") or ""),
                    port=int(it.get("port") or 0),
                    title=str(http_svc.get("title") or ""),
                    source=engine,
                    service=str(svc.get("name") or ""),
                    country=str((it.get("location") or {}).get("country_cn") or ""),
                ))
            return _ok(engine, query, assets, total=(data.get("meta") or {}).get("pagination", {}).get("total"))
    return _err(engine, query, f"所有 quake key 均限流/失败，最后: {last}")


async def _hunter(query: str, size: int = 100) -> dict[str, Any]:
    engine = "hunter"
    keys = _live_keys(engine, _keys("HUNTER_KEYS"))
    if not keys:
        return _err(engine, query, "未配置 hunter key（HUNTER_KEYS）")
    size = _clamp(size)
    page_size = min(size, 100)
    search_b64 = base64.urlsafe_b64encode(query.encode()).decode()
    last = "未知错误"
    async with _client() as c:
        for key in keys:
            assets: list[dict[str, Any]] = []
            page = 1
            hard_err = ""
            while len(assets) < size:
                try:
                    r = await c.get(HUNTER_API, params={
                        "api-key": key, "search": search_b64,
                        "page": page, "page_size": page_size, "is_web": "3",
                    })
                    data = await _json(r)
                except Exception as e:
                    hard_err = f"请求异常: {e}"
                    break
                msg = str(data.get("message") or "")
                if r.status_code != 200 or data.get("code") != 200:
                    if _quota(r.status_code, msg) or _quota(0, str(data.get("code"))):
                        _exhausted[engine].add(key)
                        last = f"限流/配额: {msg or data.get('code')}"
                    else:
                        hard_err = f"Hunter 错误: {msg or data.get('code') or r.status_code}"
                    break
                arr = (data.get("data") or {}).get("arr") or []
                if not arr:
                    break
                for it in arr:
                    comp = it.get("component") or []
                    assets.append(_asset(
                        host=str(it.get("domain") or ""), ip=str(it.get("ip") or ""),
                        port=int(it.get("port") or 0), title=str(it.get("web_title") or ""),
                        url=str(it.get("url") or ""), source=engine,
                        server=str(comp[0].get("name")) if comp and isinstance(comp[0], dict) else "",
                        country=str(it.get("country") or ""), city=str(it.get("city") or ""),
                    ))
                if len(arr) < page_size:
                    break
                page += 1
            if hard_err:
                return _err(engine, query, hard_err)
            if assets or key not in _exhausted[engine]:
                return _ok(engine, query, assets[:size])
    return _err(engine, query, f"所有 hunter key 均限流/失败，最后: {last}")


async def _zoomeye(query: str, size: int = 100) -> dict[str, Any]:
    engine = "zoomeye"
    keys = _live_keys(engine, _keys("ZOOMEYE_KEY"))
    if not keys:
        return _err(engine, query, "未配置 zoomeye key（ZOOMEYE_KEY）")
    size = _clamp(size)
    per_page = 20  # zoomeye host/search 固定每页 20
    last = "未知错误"
    async with _client() as c:
        for key in keys:
            assets: list[dict[str, Any]] = []
            page = 1
            total = None
            hard_err = ""
            while len(assets) < size:
                try:
                    r = await c.get(ZOOMEYE_API, params={"query": query, "page": page},
                                    headers={"API-KEY": key})
                    data = await _json(r)
                except Exception as e:
                    hard_err = f"请求异常: {e}"
                    break
                msg = str(data.get("error") or data.get("message") or "")
                if r.status_code != 200 or msg:
                    if _quota(r.status_code, msg):
                        _exhausted[engine].add(key)
                        last = f"限流/配额: {msg or r.status_code}"
                    else:
                        hard_err = f"ZoomEye 错误: {msg or r.status_code}"
                    break
                matches = data.get("matches") or []
                total = data.get("total")
                if not matches:
                    break
                for it in matches:
                    domains = it.get("domains") or []
                    portinfo = it.get("portinfo") or {}
                    geoinfo = it.get("geoinfo") or {}
                    assets.append(_asset(
                        host=str(domains[0]) if domains else "",
                        ip=str(it.get("ip") or ""),
                        port=int(portinfo.get("port") or 0),
                        title=str(geoinfo.get("title") or ""),
                        source=engine,
                        service=str(portinfo.get("service") or ""),
                        country=str(((geoinfo.get("country") or {}).get("names") or {}).get("en") or ""),
                    ))
                if len(matches) < per_page:
                    break
                page += 1
            if hard_err:
                return _err(engine, query, hard_err)
            if assets or key not in _exhausted[engine]:
                return _ok(engine, query, assets[:size], total=total)
    return _err(engine, query, f"所有 zoomeye key 均限流/失败，最后: {last}")


async def _shodan(query: str, size: int = 100) -> dict[str, Any]:
    engine = "shodan"
    keys = _live_keys(engine, _keys("SHODAN_KEY"))
    if not keys:
        return _err(engine, query, "未配置 shodan key（SHODAN_KEY）")
    size = _clamp(size)
    last = "未知错误"
    async with _client(overseas=True) as c:
        for key in keys:
            assets: list[dict[str, Any]] = []
            page = 1
            hard_err = ""
            total = None
            while len(assets) < size:
                try:
                    r = await c.get(SHODAN_API, params={"key": key, "query": query, "page": page})
                    data = await _json(r)
                except Exception as e:
                    hard_err = f"请求异常: {e}"
                    break
                msg = str(data.get("error") or "")
                if r.status_code != 200 or msg:
                    if _quota(r.status_code, msg):
                        _exhausted[engine].add(key)
                        last = f"限流/配额: {msg or r.status_code}"
                    else:
                        hard_err = f"Shodan 错误: {msg or r.status_code}"
                    break
                matches = data.get("matches") or []
                total = data.get("total")
                if not matches:
                    break
                for it in matches:
                    hostnames = it.get("hostnames") or []
                    http = it.get("http") or {}
                    assets.append(_asset(
                        host=str(hostnames[0]) if hostnames else "",
                        ip=str(it.get("ip_str") or ""),
                        port=int(it.get("port") or 0),
                        title=str(http.get("title") or ""),
                        source=engine,
                        product=str(it.get("product") or ""),
                        country=str((it.get("location") or {}).get("country_name") or ""),
                        os=str(it.get("os") or ""),
                    ))
                if len(matches) < 100:
                    break
                page += 1
            if hard_err:
                return _err(engine, query, hard_err)
            if assets or key not in _exhausted[engine]:
                return _ok(engine, query, assets[:size], total=total)
    return _err(engine, query, f"所有 shodan key 均限流/失败，最后: {last}")


async def _zerozone(query: str, size: int = 100, query_type: str = "site") -> dict[str, Any]:
    engine = "zerozone"
    keys = _live_keys(engine, _keys("ZEROZONE_KEYS"))
    if not keys:
        return _err(engine, query, "未配置 zerozone key（ZEROZONE_KEYS）")
    size = _clamp(size)
    pagesize = min(size, 100)
    last = "未知错误"
    async with _client() as c:
        for key in keys:
            assets: list[dict[str, Any]] = []
            page = 1
            hard_err = ""
            while len(assets) < size:
                body = {"query": query, "query_type": query_type,
                        "page": page, "pagesize": pagesize, "zone_key_id": key}
                try:
                    r = await c.post(ZEROZONE_API, json=body,
                                     headers={"Content-Type": "application/json"})
                    data = await _json(r)
                except Exception as e:
                    hard_err = f"请求异常: {e}"
                    break
                code = data.get("code")
                if str(code) not in ("0", "200", "None"):
                    msg = str(data.get("message") or "")
                    if _quota(r.status_code, msg) or _quota(0, str(code)):
                        _exhausted[engine].add(key)
                        last = f"限流/配额: {msg or code}"
                    else:
                        hard_err = f"0.zone 错误: {msg or code or r.status_code}"
                    break
                raw = data.get("data")
                items: list[Any] = []
                if isinstance(raw, list):
                    items = raw
                elif isinstance(raw, dict):
                    for k in ("list", "data", "items"):
                        if isinstance(raw.get(k), list):
                            items = raw[k]
                            break
                if not items:
                    break
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    url = str(it.get("url") or it.get("URL") or "")
                    host = str(it.get("host") or it.get("domain") or it.get("site") or "")
                    if not host and url:
                        host = httpx.URL(url if "://" in url else f"http://{url}").host or ""
                    port = 0
                    try:
                        port = int(it.get("port") or 0)
                    except Exception:
                        pass
                    assets.append(_asset(
                        host=host, ip=str(it.get("ip") or it.get("Ip") or ""),
                        port=port, title=str(it.get("title") or it.get("web_title") or ""),
                        url=url, source=engine,
                    ))
                if len(items) < pagesize:
                    break
                page += 1
            if hard_err:
                return _err(engine, query, hard_err)
            if assets or key not in _exhausted[engine]:
                return _ok(engine, query, assets[:size])
    return _err(engine, query, f"所有 zerozone key 均限流/失败，最后: {last}")


async def _censys(query: str, size: int = 100) -> dict[str, Any]:
    engine = "censys"
    aid, secret = _censys_auth()
    if not (aid and secret):
        return _err(engine, query, "未配置 censys 凭据（CENSYS_API_ID/CENSYS_API_SECRET）")
    size = _clamp(size)
    assets: list[dict[str, Any]] = []
    cursor = ""
    async with _client(overseas=True) as c:
        while len(assets) < size:
            payload: dict[str, Any] = {"q": query, "per_page": min(size, 100)}
            if cursor:
                payload["cursor"] = cursor
            try:
                r = await c.post(CENSYS_API, json=payload, auth=(aid, secret),
                                 headers={"Accept": "application/json"})
                data = await _json(r)
            except Exception as e:
                return _err(engine, query, f"请求异常: {e}")
            if r.status_code != 200:
                msg = str(data.get("error") or data.get("message") or "")
                return _err(engine, query, f"Censys 错误: {msg or r.status_code}")
            result = data.get("result") or {}
            hits = result.get("hits") or []
            if not hits:
                break
            for it in hits:
                names = it.get("names") or []
                if not names:
                    continue
                assets.append(_asset(
                    host=str(names[0]), source=engine,
                    title=str(it.get("subject_dn") or "")[:80],
                    fingerprint=str(it.get("fingerprint_sha256") or ""),
                    issuer=str(it.get("issuer_dn") or "")[:80],
                ))
            cursor = str((result.get("links") or {}).get("next") or "")
            if not cursor:
                break
    return _ok(engine, query, assets[:size])


async def _daydaymap(query: str, size: int = 100) -> dict[str, Any]:
    engine = "daydaymap"
    keys = _live_keys(engine, _keys("DAYDAYMAP_KEY"))
    if not keys:
        return _err(engine, query, "未配置 daydaymap key（DAYDAYMAP_KEY）")
    size = _clamp(size)
    keyword_b64 = base64.b64encode(query.encode()).decode()
    last = "未知错误"
    async with _client() as c:
        for key in keys:
            assets: list[dict[str, Any]] = []
            hard_err = ""
            for page in range(1, 6):  # 与 Go 端一致最多 5 页
                if len(assets) >= size:
                    break
                try:
                    r = await c.post(DAYDAYMAP_API,
                                     headers={"api-key": key, "Content-Type": "application/json"},
                                     json={"keyword": keyword_b64, "page": page, "page_size": 100})
                    data = await _json(r)
                except Exception as e:
                    hard_err = f"请求异常: {e}"
                    break
                code = str(data.get("code"))
                if code not in ("200", "0"):
                    msg = str(data.get("msg") or data.get("message") or "")
                    if _quota(r.status_code, msg) or _quota(0, code):
                        _exhausted[engine].add(key)
                        last = f"限流/配额: {msg or code}"
                    else:
                        hard_err = f"DayDayMap 错误: {msg or code or r.status_code}"
                    break
                items = (data.get("data") or {}).get("list") or []
                if not items:
                    break
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    host = str(it.get("host") or it.get("domain") or "").lower()
                    assets.append(_asset(
                        host=host, ip=str(it.get("ip") or ""),
                        port=int(it.get("port") or 0),
                        title=str(it.get("title") or ""),
                        url=str(it.get("url") or ""), source=engine,
                        domain=str(it.get("domain") or ""),
                    ))
                if len(items) < 100:
                    break
            if hard_err:
                return _err(engine, query, hard_err)
            if assets or key not in _exhausted[engine]:
                return _ok(engine, query, assets[:size])
    return _err(engine, query, f"所有 daydaymap key 均限流/失败，最后: {last}")


# ---------------------------------------------------------------- bdziyi 三变体

def _bd_headers(referer: str, content_type: str = "") -> dict[str, str]:
    h = {
        "User-Agent": BD_UA,
        "Referer": referer,
        "Origin": "https://bdziyi.com",
        "Accept": "application/json, text/plain, */*",
        "Cookie": _bdziyi_cookie(),
    }
    if content_type:
        h["Content-Type"] = content_type
    return h


async def _bdziyi_fofa(query: str, size: int = 100) -> dict[str, Any]:
    engine = "bdziyi_fofa"
    if not _bdziyi_cookie():
        return _err(engine, query, "未配置 bdziyi cookie（BDZIYI_COOKIE）")
    size = _clamp(size)
    # 站点只接受 100/1000/10000 三档 size，其他值报「查询参数不支持」
    size = 100 if size <= 100 else (1000 if size <= 1000 else 10000)
    # 2026-09 站点改版为「棉花糖搜索引擎」：GET api.php?action=status 取 csrf_token，
    # POST api.php {action:query, provider:1-6, query, size, request_id, csrf_token}，
    # 成功信封 success=true，结果在 data.results（[url, ip, title, port, 备案, 协议]）。
    headers = _bd_headers("https://bdziyi.com/hygj/ssyq/", "application/json")
    async with _client(timeout=60.0) as c:
        csrf = ""
        exhausted: set[int] = set()
        points: Any = None
        for _ in range(2):
            try:
                r = await c.get(BD_SSYQ_API, params={"action": "status"}, headers=headers)
                st = (await _json(r)).get("data") or {}
            except Exception as e:
                return _err(engine, query, f"status 请求异常: {e}")
            csrf = str(st.get("csrf_token") or "")
            if csrf:
                break
            await asyncio.sleep(1)
        if not csrf:
            return _err(engine, query, "未拿到 csrf_token（cookie 失效？）")
        points = st.get("points")
        for p in st.get("exhausted_providers") or []:
            try:
                exhausted.add(int(p))
            except Exception:
                pass

        last = "未知错误"
        csrf_refreshed = False
        for provider in range(1, 7):
            if provider in exhausted:
                continue
            body = {
                "action": "query",
                "provider": provider,
                "query": query,
                "size": size,
                "request_id": str(uuid.uuid4()),
                "csrf_token": csrf,
            }
            try:
                r = await c.post(BD_SSYQ_API, headers=headers, json=body)
                resp = await _json(r)
            except Exception as e:
                last = f"请求异常: {e}"
                continue
            if resp.get("code") == "csrf_expired" and not csrf_refreshed:
                csrf_refreshed = True
                try:
                    r2 = await c.get(BD_SSYQ_API, params={"action": "status"}, headers=headers)
                    csrf = str(((await _json(r2)).get("data") or {}).get("csrf_token") or csrf)
                except Exception:
                    pass
                try:
                    r = await c.post(BD_SSYQ_API, headers=headers,
                                     json={**body, "csrf_token": csrf, "request_id": str(uuid.uuid4())})
                    resp = await _json(r)
                except Exception as e:
                    last = f"请求异常: {e}"
                    continue
            data = resp.get("data") or {}
            results = data.get("results")
            if r.status_code == 200 and resp.get("success") is True and isinstance(results, list):
                assets = []
                for row in results:
                    if not isinstance(row, list) or len(row) < 2:
                        continue
                    u = str(row[0]).strip()
                    host = ""
                    if u:
                        try:
                            host = httpx.URL(u if "://" in u else f"http://{u}").host or ""
                        except Exception:
                            pass
                    port = 0
                    if len(row) > 3:
                        try:
                            port = int(row[3])
                        except Exception:
                            pass
                    assets.append(_asset(
                        host=host, ip=str(row[1]).strip(), port=port,
                        title=str(row[2]).strip() if len(row) > 2 else "",
                        url=u, source=engine,
                        icp=str(row[4]).strip() if len(row) > 4 else "",
                        protocol=str(row[5]).strip().lower() if len(row) > 5 else "",
                    ))
                    if len(assets) >= size:
                        break
                return _ok(engine, query, assets,
                           remaining_points=data.get("remaining_points"),
                           provider=provider)
            msg = str(resp.get("message") or "")
            last = f"接口{provider}: {msg or f'HTTP {r.status_code}'}"
            for p in data.get("exhausted_providers") or []:
                try:
                    exhausted.add(int(p))
                except Exception:
                    pass
            retry_after = resp.get("retry_after")
            if retry_after:
                await asyncio.sleep(min(int(retry_after), 10))
    return _err(engine, query, f"bdziyi_fofa 所有接口失败: {last}", points=points)


async def _bdziyi_ze(query: str, size: int = 100, sub_type: str = "v4") -> dict[str, Any]:
    engine = "bdziyi_ze"
    if not _bdziyi_cookie():
        return _err(engine, query, "未配置 bdziyi cookie（BDZIYI_COOKIE）")
    size = _clamp(size)
    page_size = min(size, 500)
    max_pages = min((size + page_size - 1) // page_size, 5)
    headers = _bd_headers("https://bdziyi.com/hygj/zeyq/", "application/x-www-form-urlencoded")
    assets: list[dict[str, Any]] = []
    async with _client(timeout=60.0) as c:
        for page in range(1, max_pages + 1):
            try:
                r = await c.post(BD_ZE_API, headers=headers, data={
                    "query": query, "page": page, "pagesize": page_size, "sub_type": sub_type,
                })
                data = await _json(r)
            except Exception as e:
                if page == 1:
                    return _err(engine, query, f"请求异常: {e}")
                break
            if r.status_code != 200:
                if page == 1:
                    return _err(engine, query, f"HTTP {r.status_code}（cookie 失效或对方故障）")
                break
            code = str(data.get("code"))
            if code not in ("60000", "200", "0", "None"):
                if page == 1:
                    return _err(engine, query, f"code={code} msg={data.get('message')}")
                break
            items = data.get("data") or data.get("results") or []
            if not isinstance(items, list) or not items:
                break
            for it in items:
                if not isinstance(it, dict):
                    continue
                title = it.get("title")
                if isinstance(title, list):
                    title = " ".join(str(t).strip() for t in title if str(t).strip())
                assets.append(_asset(
                    host=str(it.get("domain") or "").lower(),
                    ip=str(it.get("ip") or ""),
                    port=int(it.get("port") or 0),
                    title=str(title or ""),
                    source=engine,
                ))
                if len(assets) >= size:
                    break
            if len(items) < page_size or len(assets) >= size:
                break
            await asyncio.sleep(1.5)  # 翻页间隔
    return _ok(engine, query, assets[:size])


async def _bdziyi_icp(target: str, qtype: str = "web", max_wait_sec: int = 60) -> dict[str, Any]:
    engine = "bdziyi_icp"
    if not _bdziyi_cookie():
        return _err(engine, target, "未配置 bdziyi cookie（BDZIYI_COOKIE）")
    qtype = (qtype or "web").lower()
    if qtype not in ("web", "app", "mapp", "kapp"):
        qtype = "web"
    async with _client(timeout=60.0) as c:
        try:
            r = await c.post(BD_ICP_QUERY,
                             headers=_bd_headers("https://bdziyi.com/icp/", "application/json"),
                             json={"action": "single", "target": target.strip(), "type": qtype})
            sub = await _json(r)
        except Exception as e:
            return _err(engine, target, f"提交异常: {e}")
        if r.status_code != 200:
            return _err(engine, target, f"提交 HTTP {r.status_code}")
        if str(sub.get("status")) != "success" or not sub.get("task_id"):
            return _err(engine, target, f"提交失败: {sub.get('message')}")
        task_id = str(sub["task_id"])

        poll_headers = _bd_headers("https://bdziyi.com/icp/")
        log_offset = 0
        deadline = asyncio.get_event_loop().time() + max_wait_sec
        final: dict[str, Any] | None = None
        while asyncio.get_event_loop().time() < deadline:
            try:
                pr = await c.get(BD_ICP_POLL, headers=poll_headers,
                                 params={"task_id": task_id, "log_offset": log_offset})
                j = await _json(pr)
            except Exception:
                await asyncio.sleep(1.5)
                continue
            if j.get("log_offset") is not None:
                try:
                    log_offset = int(j["log_offset"])
                except Exception:
                    pass
            status = str(j.get("status") or "").lower()
            if status in ("done", "success", "completed"):
                final = j
                break
            if status in ("failed", "error"):
                return _err(engine, target, f"站点失败: {j.get('error')}")
            await asyncio.sleep(1.5)
        if final is None:
            return _err(engine, target, f"超时（{max_wait_sec}s 未完成）")

        rows = final.get("result") or []
        records = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            records.append({
                "domain": str(row.get("domain") or "").lower(),
                "unitName": str(row.get("unitName") or ""),
                "mainLicence": str(row.get("mainLicence") or ""),
                "serviceLicence": str(row.get("serviceLicence") or ""),
                "natureName": str(row.get("natureName") or ""),
                "contentTypeName": str(row.get("contentTypeName") or ""),
                "updateRecordTime": str(row.get("updateRecordTime") or ""),
            })
        lines = [f"{x['domain']} | {x['serviceLicence'] or x['mainLicence']} | {x['unitName']}" for x in records]
        return {"engine": engine, "query": target, "count": len(records),
                "records": records, "text": "\n".join(lines)}


# ---------------------------------------------------------------- 注册表 / fan-out

async def _run_engine(name: str, query: str, size: int) -> dict[str, Any]:
    if name == "fofa":
        return await _fofa(query, size)
    if name == "quake":
        return await _quake(query, size)
    if name == "hunter":
        return await _hunter(query, size)
    if name == "zoomeye":
        return await _zoomeye(query, size)
    if name == "shodan":
        return await _shodan(query, size)
    if name == "zerozone":
        return await _zerozone(query, size)
    if name == "censys":
        return await _censys(query, size)
    if name == "daydaymap":
        return await _daydaymap(query, size)
    if name == "bdziyi_fofa":
        return await _bdziyi_fofa(query, size)
    if name == "bdziyi_ze":
        return await _bdziyi_ze(query, size)
    return _err(name, query, f"未知引擎 {name}")


def _configured() -> dict[str, bool]:
    bd = bool(_bdziyi_cookie())
    aid, secret = _censys_auth()
    return {
        "fofa": bool(_fofa_accounts()),
        "quake": bool(_keys("QUAKE_KEYS")),
        "hunter": bool(_keys("HUNTER_KEYS")),
        "zoomeye": bool(_keys("ZOOMEYE_KEY")),
        "shodan": bool(_keys("SHODAN_KEY")),
        "zerozone": bool(_keys("ZEROZONE_KEYS")),
        "censys": bool(aid and secret),
        "daydaymap": bool(_keys("DAYDAYMAP_KEY")),
        "bdziyi_fofa": bd,
        "bdziyi_ze": bd,
        "bdziyi_icp": bd,
    }


def _default_query(engine: str, target: str) -> str:
    t = target.strip()
    return {
        "fofa": f'domain="{t}"',
        "quake": f'domain:"{t}"',
        "hunter": f'domain="{t}"',
        "zoomeye": f'site:"{t}"',
        "shodan": f'hostname:"{t}"',
        "zerozone": t,
        "censys": f"names: {t}",
        "daydaymap": f'domain="{t}"',
        "bdziyi_fofa": f'domain="{t}"',
        "bdziyi_ze": f'domain="{t}"',
    }.get(engine, t)


# ---------------------------------------------------------------- MCP 工具

@mcp.prompt()
async def search_prompt(query_params: str, assets_data: str) -> str:
    """生成包含资产上下文的安全分析提示词。"""
    return (
        f"你是一个资深网络安全分析师，请基于以下查询条件：{query_params}\n"
        f"和发现的资产信息：\n{assets_data}\n\n"
        "请分析潜在安全风险并提供以下内容：\n"
        "1. 资产暴露面分析\n2. 潜在漏洞评估\n3. 加固建议"
    )


@mcp.tool()
async def list_engines() -> dict[str, Any]:
    """列出全部测绘引擎及当前可用状态（是否已配 key/cookie、会话内是否被限流）。"""
    conf = _configured()
    return {
        "engines": [
            {
                "name": name,
                "configured": ok,
                "exhausted_keys": len(_exhausted.get(name, set())),
                "note": {
                    "bdziyi_fofa": "bdziyi.com 的 FOFA 代理（蹭数据，限速 5s/次）",
                    "bdziyi_ze": "bdziyi.com 的 ZoomEye 代理（蹭数据）",
                    "bdziyi_icp": "bdziyi.com 的工信部 ICP 备案异步查询（慢，含滑块/OCR）",
                    "censys": "证书搜索（result.hits[].names）",
                }.get(name, ""),
            }
            for name, ok in conf.items()
        ],
        "proxy_for_overseas": PROXY or "(direct)",
    }


@mcp.tool()
async def fofa_search(query: str, size: int = 100) -> dict[str, Any]:
    """FOFA 资产搜索（原生 DSL，如 domain="example.com" && port="443"）。多账号/key 自动轮换。

    Args:
        query: FOFA DSL 查询语句
        size: 返回条数（1-1000，默认 100）
    """
    return await _fofa(query, size)


@mcp.tool()
async def quake_search(query: str, size: int = 100) -> dict[str, Any]:
    """360 Quake 资产搜索（DSL 如 domain:"example.com"）。多 key 自动轮换。

    Args:
        query: Quake DSL 查询语句
        size: 返回条数（1-500，默认 100）
    """
    return await _quake(query, size)


@mcp.tool()
async def hunter_search(query: str, size: int = 100) -> dict[str, Any]:
    """奇安信 Hunter 资产搜索（DSL 如 domain="example.com"）。多 key 自动轮换，自动翻页。

    Args:
        query: Hunter DSL 查询语句
        size: 返回条数（默认 100）
    """
    return await _hunter(query, size)


@mcp.tool()
async def zoomeye_search(query: str, size: int = 100) -> dict[str, Any]:
    """ZoomEye 资产搜索（DSL 如 site:"example.com"），API-KEY 头鉴权，自动翻页（每页 20）。

    Args:
        query: ZoomEye DSL 查询语句
        size: 返回条数（默认 100）
    """
    return await _zoomeye(query, size)


@mcp.tool()
async def shodan_search(query: str, size: int = 100) -> dict[str, Any]:
    """Shodan 资产搜索（如 hostname:"example.com"），自动翻页（每页 100）。走 CEHUI_PROXY。

    Args:
        query: Shodan 查询语句
        size: 返回条数（默认 100）
    """
    return await _shodan(query, size)


@mcp.tool()
async def zerozone_search(query: str, size: int = 100, query_type: str = "site") -> dict[str, Any]:
    """0.zone（zerozone）资产搜索。多 key 自动轮换，自动翻页。

    Args:
        query: 查询关键词（域名/企业名等）
        size: 返回条数（默认 100）
        query_type: 查询类型（site/app/apk 等，默认 site）
    """
    return await _zerozone(query, size, query_type)


@mcp.tool()
async def censys_search(query: str, size: int = 100) -> dict[str, Any]:
    """Censys 证书搜索（如 names: example.com），Basic Auth，游标翻页。走 CEHUI_PROXY。

    Args:
        query: Censys 查询语句
        size: 返回条数（默认 100）
    """
    return await _censys(query, size)


@mcp.tool()
async def daydaymap_search(query: str, size: int = 100) -> dict[str, Any]:
    """DayDayMap 资产搜索（DSL 如 domain="example.com"），keyword 需 base64，最多 5 页。

    Args:
        query: DayDayMap DSL 查询语句
        size: 返回条数（默认 100）
    """
    return await _daydaymap(query, size)


@mcp.tool()
async def bdziyi_fofa_search(query: str, size: int = 100) -> dict[str, Any]:
    """bdziyi.com 的 FOFA 代理（蹭数据，不耗自己 F 点；2026-09 改版为棉花糖搜索，api.php + csrf，6 接口自动轮换）。

    Args:
        query: FOFA DSL 查询语句（& 会自动转义）
        size: 返回条数（默认 100）
    """
    return await _bdziyi_fofa(query, size)


@mcp.tool()
async def bdziyi_zoomeye_search(query: str, size: int = 100, sub_type: str = "v4") -> dict[str, Any]:
    """bdziyi.com 的 ZoomEye 代理（蹭数据），自动翻页（单页上限 500，最多 5 页）。

    Args:
        query: ZoomEye DSL 查询语句
        size: 返回条数（默认 100）
        sub_type: v4 / v6 / web（默认 v4）
    """
    return await _bdziyi_ze(query, size, sub_type)


@mcp.tool()
async def bdziyi_icp_search(target: str, qtype: str = "web", max_wait_sec: int = 60) -> dict[str, Any]:
    """bdziyi.com 的工信部 ICP 备案查询（异步任务 + 轮询；慢，含滑块/OCR，消耗站点点数）。

    Args:
        target: 域名 / 公司名 / 关键词
        qtype: web / app / mapp / kapp（默认 web）
        max_wait_sec: 轮询最长等待秒数（默认 60）
    """
    return await _bdziyi_icp(target, qtype, max_wait_sec)


@mcp.tool()
async def cehui_search(target: str, size: int = 100, engines: str = "") -> dict[str, Any]:
    """增强测绘统一出口：对目标 fan-out 所有已配引擎（并发），结果按 ip+port+host 去重合并。

    Args:
        target: 根域 / IP / 关键词（各引擎自动套默认 DSL：fofa domain="t"、quake domain:"t"、
                shodan hostname:"t"、zoomeye site:"t"、censys names: t、zerozone 裸词等）
        size: 每个引擎的返回条数上限（默认 100）
        engines: 逗号分隔的引擎子集（如 "fofa,quake,bdziyi_ze"）；留空 = 全部已配引擎
    """
    conf = _configured()
    if engines.strip():
        wanted = [e.strip() for e in engines.split(",") if e.strip()]
        selected = [e for e in wanted if e in conf and e != "bdziyi_icp"]
    else:
        selected = [e for e, ok in conf.items() if ok and e != "bdziyi_icp"]
    if not selected:
        return {"error": "没有可用的已配置引擎", "configured": conf}

    async def one(name: str) -> dict[str, Any]:
        q = _default_query(name, target)
        try:
            return await _run_engine(name, q, size)
        except Exception as e:
            return _err(name, q, f"未捕获异常: {e}")

    results = await asyncio.gather(*(one(e) for e in selected))

    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    summary: dict[str, Any] = {}
    for res in results:
        name = res.get("engine", "?")
        if "error" in res:
            summary[name] = {"error": res["error"]}
            continue
        summary[name] = {"count": res.get("count", 0), "total": res.get("total")}
        for a in res.get("assets") or []:
            key = (str(a.get("ip") or ""), int(a.get("port") or 0), str(a.get("host") or a.get("url") or ""))
            if key in seen:
                continue
            seen.add(key)
            merged.append(a)

    lines = [f"[{a['source']}] {a.get('host') or '-'} | {a.get('ip') or '-'} | "
             f"{a.get('port') or '-'} | {a.get('title') or '-'}" for a in merged[:300]]
    return {
        "target": target,
        "engines_used": selected,
        "summary": summary,
        "merged_count": len(merged),
        "merged_assets": merged[:300],
        "text": "\n".join(lines),
    }


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
