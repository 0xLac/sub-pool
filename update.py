#!/usr/bin/env python3
"""Aggregate public proxy subscription sources, dedupe, latency-test, export.

Outputs (in ./output):
  v2ray-base64.txt  - base64 of alive links (sorted by latency)
  clash.yaml        - Clash/Mihomo config with proxies + groups
  singbox.json      - sing-box config with outbounds + selector

No third-party deps besides PyYAML.
"""
from __future__ import annotations

import base64
import json
import random
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "output"
SOURCES = ROOT / "sources.txt"

MAX_TEST = 6000      # max candidates to latency-test per run
MAX_KEEP = 0         # 0 = no global cap; per-protocol TYPE_QUOTA is the only limit
LAT_MAX = 800        # drop nodes slower than this (ms) - quality over quantity
MIN_PER_REGION = 5   # at least this many nodes per region (still bound by TYPE_QUOTA)
CONCURRENCY = 128
TIMEOUT = 1.5
UA = "Mozilla/5.0 (compatible; sub-pool/1.0)"


# ---------------------------------------------------------------- fetching
def fetch(url: str) -> str:
    last = None
    for _ in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8", "ignore")
        except Exception as e:  # retry transient timeouts
            last = e
            time.sleep(1.5)
    raise last


def maybe_b64(text: str) -> str:
    t = text.strip()
    if "://" in t:
        return t
    try:
        d = base64.b64decode(t + "=" * (-len(t) % 4)).decode("utf-8", "ignore")
        return d if "://" in d else t
    except Exception:
        return t


# ---------------------------------------------------------------- parsing
def _int(v, default=0):
    try:
        return int(v)
    except Exception:
        return default


def _shadowtls_plugin(plugin: str):
    """ss://...?plugin=shadow-tls;host=..;password=..;version=3 -> dict or None.

    ShadowTLS 没有独立可用的出站，它必须包一个内层协议；公开源里的实际形态
    就是 SS + shadow-tls 插件，所以这里把它升级成独立的 shadowtls 节点类型。
    """
    if not plugin or "shadow-tls" not in plugin.lower():
        return None
    opts = {}
    for part in plugin.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            opts[k.strip().lower()] = v.strip()
    pwd = opts.get("password")
    if not pwd:
        return None
    return {
        "stls_host": opts.get("host") or "",
        "stls_password": pwd,
        "stls_version": _int(opts.get("version", "3"), 3) or 3,
    }


def parse_link(link: str):
    """Return a normalized node dict or None."""
    try:
        if link.startswith("vmess://"):
            raw = link[8:].split("#")[0]
            j = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore"))
            host = str(j.get("add") or "").strip()
            port = _int(j.get("port"))
            if not host or not port:
                return None
            return {
                "type": "vmess",
                "name": str(j.get("ps") or ""),
                "server": host,
                "port": port,
                "uuid": str(j.get("id") or ""),
                "aid": _int(j.get("aid")),
                "scy": str(j.get("scy") or "auto"),
                "net": str(j.get("net") or "tcp"),
                "host": str(j.get("host") or ""),
                "path": str(j.get("path") or ""),
                "tls": str(j.get("tls") or "").lower() in ("tls", "reality"),
                "sni": str(j.get("sni") or j.get("host") or ""),
                "fp": str(j.get("fp") or ""),
            }

        u = urllib.parse.urlsplit(link)
        q = urllib.parse.parse_qs(u.query)
        q1 = lambda k, d="": (q.get(k) or [d])[0]
        host = (u.hostname or "").strip()
        port = u.port or 0
        if link.startswith("naive+https://") and not port:
            port = 443
        if not host or not port:
            return None
        frag = urllib.parse.unquote(u.fragment or "")

        if link.startswith("vless://"):
            return {
                "type": "vless",
                "name": frag,
                "server": host,
                "port": port,
                "uuid": u.username or "",
                "flow": q1("flow"),
                "net": q1("type", "tcp"),
                "host": q1("host"),
                "path": q1("path") or q1("serviceName"),
                "security": q1("security", "none"),
                "sni": q1("sni") or q1("host"),
                "fp": q1("fp"),
                "pbk": q1("pbk"),
                "sid": q1("sid"),
            }

        if link.startswith("trojan://"):
            return {
                "type": "trojan",
                "name": frag,
                "server": host,
                "port": port,
                "password": urllib.parse.unquote(u.username or ""),
                "net": q1("type", "tcp"),
                "host": q1("host"),
                "path": q1("path") or q1("serviceName"),
                "sni": q1("sni") or q1("peer") or host,
            }

        if link.startswith("ss://"):
            userinfo = u.username or ""
            pwd = u.password or ""
            if pwd:
                method, password = urllib.parse.unquote(userinfo), urllib.parse.unquote(pwd)
            else:
                raw = base64.b64decode(userinfo + "=" * (-len(userinfo) % 4)).decode("utf-8", "ignore")
                if ":" not in raw:
                    return None
                method, password = raw.split(":", 1)
            method = (method or "").strip().lower()
            if method not in SS_METHODS:
                return None  # 丢弃 rc4-md5 / aes-256-cfb / aes-128-cfb 等已破解加密
            base = {"name": frag, "server": host, "port": port,
                    "method": method, "password": password}
            st = _shadowtls_plugin(q1("plugin"))
            if st:
                return {"type": "shadowtls", **base, **st}
            return {"type": "ss", **base}

        if link.startswith("tuic://"):
            uuid, _, password = (u.username or "").partition(":")
            return {
                "type": "tuic",
                "name": frag,
                "server": host,
                "port": port,
                "uuid": urllib.parse.unquote(uuid),
                "password": urllib.parse.unquote(password),
                "congestion_control": q1("congestion_control", "bbr"),
                "udp_relay_mode": q1("udp_relay_mode", "native"),
                "alpn": q1("alpn", "h3"),
                "sni": q1("sni") or q1("peer") or host,
            }

        if link.startswith("mieru://"):
            return {
                "type": "mieru",
                "name": frag,
                "server": host,
                "port": port,
                "username": urllib.parse.unquote(u.username or ""),
                "password": urllib.parse.unquote(u.password or ""),
                "transport": q1("transport", "TCP").upper(),
                "multiplexing": q1("multiplexing", "MULTIPLEXING_LOW").upper(),
            }

        if link.startswith(("hysteria2://", "hy2://")):
            return {
                "type": "hysteria2",
                "name": frag,
                "server": host,
                "port": port,
                "password": urllib.parse.unquote(u.username or ""),
                "sni": q1("sni") or host,
                "insecure": q1("insecure") in ("1", "true"),
            }

        if link.startswith("anytls://"):
            return {
                "type": "anytls",
                "name": frag,
                "server": host,
                "port": port,
                "password": urllib.parse.unquote(u.username or ""),
                "sni": q1("sni") or q1("peer") or host,
                "insecure": q1("insecure") in ("1", "true"),
            }

        if link.startswith("naive+https://"):
            return {
                "type": "naive",
                "name": frag,
                "server": host,
                "port": port or 443,
                "username": urllib.parse.unquote(u.username or ""),
                "password": urllib.parse.unquote(u.password or ""),
                "sni": q1("sni") or host,
                "insecure": q1("insecure") in ("1", "true"),
            }

        if link.startswith("snell://"):
            return {
                "type": "snell",
                "name": frag,
                "server": host,
                "port": port,
                "psk": urllib.parse.unquote(u.username or ""),
                "version": _int(q1("version", "4"), 4) or 4,
            }

        if link.startswith(("wireguard://", "wg://")):
            priv = urllib.parse.unquote(u.username or "")
            pub = q1("publickey") or q1("public_key") or q1("peer_public_key")
            addr = q1("address") or q1("ip") or q1("local_address")
            addrs = [a.strip() for a in addr.split(",") if a.strip()]
            if not priv or not pub or not addrs:
                return None
            return {
                "type": "wireguard",
                "name": frag,
                "server": host,
                "port": port,
                "private_key": priv,
                "peer_public_key": pub,
                "address": addrs,
                "mtu": _int(q1("mtu", "1400"), 1400) or 1400,
            }
    except Exception:
        return None
    return None


def node_key(n):
    cred = n.get("uuid") or n.get("password") or ""
    return (n["type"], n["server"].lower(), n["port"], cred)


# ---------------------------------------------------------------- latency
def tcp_ping(node):
    t0 = time.time()
    try:
        with socket.create_connection((node["server"], node["port"]), timeout=TIMEOUT):
            return int((time.time() - t0) * 1000)
    except Exception:
        return None


UDP_TYPES = {"hysteria2", "tuic"}


def quic_ping_batch(nodes, concurrency=32, timeout=3.0):
    """hysteria2 runs over QUIC: do a real QUIC/TLS handshake to measure RTT."""
    if not nodes:
        return []
    try:
        import asyncio
        import ssl
        from aioquic.asyncio.client import connect
        from aioquic.quic.configuration import QuicConfiguration
    except Exception as e:
        print(f"[warn] aioquic unavailable, dropping {len(nodes)} QUIC nodes ({e})", file=sys.stderr)
        return [None] * len(nodes)

    async def one(n, sem):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                                server_name=n.get("sni") or n["server"])
        cfg.verify_mode = ssl.CERT_NONE
        t0 = time.time()
        async with sem:
            try:
                cm = connect(n["server"], n["port"], configuration=cfg, wait_connected=True)
                await asyncio.wait_for(cm.__aenter__(), timeout=timeout)
                await cm.__aexit__(None, None, None)
                return int((time.time() - t0) * 1000)
            except Exception:
                return None

    async def run():
        sem = asyncio.Semaphore(concurrency)
        return await asyncio.gather(*[one(n, sem) for n in nodes])

    try:
        return asyncio.run(run())
    except Exception:
        return [None] * len(nodes)


def ping(node):
    return tcp_ping(node)


# ---- protocol matrix -------------------------------------------------------
# 收录 11 种协议，每协议上限 200（不跨协议补位）。
KEEP_TYPES = {"vless", "trojan", "vmess", "ss", "hysteria2", "tuic",
              "anytls", "shadowtls", "wireguard", "naive", "mieru"}
LINK_PREFIXES = ("vless://", "trojan://", "vmess://", "ss://", "hysteria2://", "hy2://",
                 "tuic://", "anytls://", "shadowtls://", "naive+https://",
                 "wireguard://", "wg://", "mieru://")
TYPE_QUOTA = {t: 200 for t in KEEP_TYPES}

# sing-box 独有：只写 singbox.json
SINGBOX_ONLY = {"naive"}
# Mihomo 独有：只写 clash.yaml
MIHOMO_ONLY = {"mieru"}

# SS 只收现代 AEAD。rc4-md5 / aes-256-cfb / aes-128-cfb 已被破解或识别，直接丢弃。
SS_METHODS = {"aes-256-gcm", "chacha20-ietf-poly1305", "aes-128-gcm",
              "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
              "2022-blake3-chacha20-poly1305"}


def proto_rank(n):
    """Lower is better: reality > vision > xhttp > anytls > hysteria2 > tuic > trojan > ss > vmess."""
    t = n["type"]
    if t == "vless":
        if (n.get("security") or "") == "reality":
            return 0
        if norm_flow(n.get("flow")) == "xtls-rprx-vision":
            return 1
        if (n.get("net") or "").lower() in ("xhttp", "splithttp"):
            return 2
        return 5
    return {"anytls": 3, "hysteria2": 4, "tuic": 5, "shadowtls": 5, "trojan": 6,
            "wireguard": 7, "ss": 7, "vmess": 8, "mieru": 8, "naive": 9}.get(t, 9)


# ---------------------------------------------------------------- regions
FLAG_TO_CODE = {
    "\U0001F1ED\U0001F1F0": "HK", "\U0001F1F9\U0001F1FC": "TW", "\U0001F1EF\U0001F1F5": "JP", "\U0001F1F8\U0001F1EC": "SG",
    "\U0001F1FA\U0001F1F8": "US", "\U0001F1F0\U0001F1F7": "KR", "\U0001F1EC\U0001F1E7": "GB", "\U0001F1E9\U0001F1EA": "DE",
    "\U0001F1F3\U0001F1F1": "NL", "\U0001F1EB\U0001F1F7": "FR", "\U0001F1F7\U0001F1FA": "RU", "\U0001F1E8\U0001F1E6": "CA",
    "\U0001F1E6\U0001F1FA": "AU", "\U0001F1EE\U0001F1F3": "IN", "\U0001F1F9\U0001F1F7": "TR", "\U0001F1E6\U0001F1F7": "AR",
    "\U0001F1F1\U0001F1F0": "LK", "\U0001F1EE\U0001F1F9": "IT", "\U0001F1EA\U0001F1F8": "ES", "\U0001F1E8\U0001F1ED": "CH",
    "\U0001F1F8\U0001F1EA": "SE", "\U0001F1F5\U0001F1F1": "PL", "\U0001F1FA\U0001F1E6": "UA", "\U0001F1FB\U0001F1F3": "VN",
    "\U0001F1F9\U0001F1ED": "TH", "\U0001F1F2\U0001F1FE": "MY", "\U0001F1F5\U0001F1ED": "PH", "\U0001F1EE\U0001F1E9": "ID",
    "\U0001F1E7\U0001F1F7": "BR", "\U0001F1FF\U0001F1E6": "ZA", "\U0001F1E6\U0001F1EA": "AE", "\U0001F1EE\U0001F1F1": "IL",
    "\U0001F1EE\U0001F1F7": "IR", "\U0001F1F0\U0001F1FF": "KZ", "\U0001F1F2\U0001F1E9": "MD", "\U0001F1F7\U0001F1F4": "RO",
    "\U0001F1EB\U0001F1EE": "FI", "\U0001F1F3\U0001F1F4": "NO", "\U0001F1E9\U0001F1F0": "DK", "\U0001F1EE\U0001F1EA": "IE",
    "\U0001F1F5\U0001F1F9": "PT", "\U0001F1E8\U0001F1FF": "CZ", "\U0001F1E6\U0001F1F9": "AT", "\U0001F1E7\U0001F1EC": "BG",
    "\U0001F1F1\U0001F1F9": "LT", "\U0001F1F1\U0001F1FB": "LV", "\U0001F1EA\U0001F1EA": "EE", "\U0001F1ED\U0001F1FA": "HU",
    "\U0001F1EC\U0001F1F7": "GR", "\U0001F1F2\U0001F1FD": "MX", "\U0001F1E8\U0001F1F1": "CL", "\U0001F1F3\U0001F1FF": "NZ",
    "\U0001F1F2\U0001F1F3": "MN", "\U0001F1F0\U0001F1ED": "KH", "\U0001F1E7\U0001F1E9": "BD", "\U0001F1F5\U0001F1F0": "PK",
    "\U0001F1F3\U0001F1EC": "NG", "\U0001F1EA\U0001F1EC": "EG", "\U0001F1F8\U0001F1E6": "SA", "\U0001F1F6\U0001F1E6": "QA",
    "\U0001F1E6\U0001F1F2": "AM", "\U0001F1EC\U0001F1EA": "GE", "\U0001F1E6\U0001F1FF": "AZ", "\U0001F1E7\U0001F1FE": "BY",
    "\U0001F1F8\U0001F1F0": "SK", "\U0001F1F8\U0001F1EE": "SI", "\U0001F1ED\U0001F1F7": "HR", "\U0001F1F7\U0001F1F8": "RS",
    "\U0001F1E8\U0001F1FE": "CY", "\U0001F1EE\U0001F1F8": "IS", "\U0001F1F1\U0001F1FA": "LU", "\U0001F1F2\U0001F1F9": "MT",
    "\U0001F1E8\U0001F1F7": "CR", "\U0001F1F5\U0001F1E6": "PA", "\U0001F1F5\U0001F1EA": "PE", "\U0001F1E8\U0001F1F4": "CO",
    "\U0001F1FA\U0001F1FE": "UY", "\U0001F1F5\U0001F1FE": "PY", "\U0001F1FB\U0001F1EA": "VE", "\U0001F1F2\U0001F1F4": "MO",
    "\U0001F1E7\U0001F1EA": "BE", "\U0001F1E6\U0001F1F1": "AL", "\U0001F1E7\U0001F1E6": "BA", "\U0001F1F2\U0001F1EA": "ME",
    "\U0001F1F2\U0001F1F0": "MK", "\U0001F1E7\U0001F1F4": "BO", "\U0001F1EA\U0001F1E8": "EC", "\U0001F1E9\U0001F1F4": "DO",
    "\U0001F1ED\U0001F1F3": "HN", "\U0001F1F3\U0001F1EE": "NI", "\U0001F1F8\U0001F1FB": "SV", "\U0001F1EC\U0001F1F9": "GT",
    "\U0001F1E8\U0001F1FA": "CU", "\U0001F1EF\U0001F1F2": "JM", "\U0001F1F9\U0001F1F9": "TT", "\U0001F1E7\U0001F1F8": "BS",
}

# (code, chinese name, keyword patterns matched as whole tokens)
REGION_RULES = [
    ("HK", "\u9999\u6e2f", ["\u9999\u6e2f", "hongkong", "hong kong", "hkg", "hk"]),
    ("TW", "\u53f0\u6e7e", ["\u53f0\u6e7e", "\u53f0\u5317", "taiwan", "taipei", "tw"]),
    ("JP", "\u65e5\u672c", ["\u65e5\u672c", "\u4e1c\u4eac", "\u5927\u962a", "japan", "tokyo", "osaka", "jp"]),
    ("SG", "\u65b0\u52a0\u5761", ["\u65b0\u52a0\u5761", "\u72ee\u57ce", "singapore", "sg"]),
    ("US", "\u7f8e\u56fd", ["\u7f8e\u56fd", "\u6d1b\u6749\u77f6", "\u5723\u4f55\u585e", "\u897f\u96c5\u56fe", "united states", "usa", "america", "los angeles", "san jose", "seattle", "new york", "dallas", "us"]),
    ("KR", "\u97e9\u56fd", ["\u97e9\u56fd", "\u9996\u5c14", "korea", "seoul", "kr"]),
    ("GB", "\u82f1\u56fd", ["\u82f1\u56fd", "\u4f26\u6566", "united kingdom", "england", "london", "uk", "gb"]),
    ("DE", "\u5fb7\u56fd", ["\u5fb7\u56fd", "\u6cd5\u5170\u514b\u798f", "germany", "frankfurt", "de"]),
    ("NL", "\u8377\u5170", ["\u8377\u5170", "\u963f\u59c6\u65af\u7279\u4e39", "netherlands", "amsterdam", "nl"]),
    ("FR", "\u6cd5\u56fd", ["\u6cd5\u56fd", "\u5df4\u9ece", "france", "paris", "fr"]),
    ("RU", "\u4fc4\u7f57\u65af", ["\u4fc4\u7f57\u65af", "\u83ab\u65af\u79d1", "russia", "moscow", "ru"]),
    ("CA", "\u52a0\u62ff\u5927", ["\u52a0\u62ff\u5927", "\u591a\u4f26\u591a", "\u6e29\u54e5\u534e", "canada", "toronto", "vancouver", "ca"]),
    ("AU", "\u6fb3\u6d32", ["\u6fb3\u6d32", "\u6fb3\u5927\u5229\u4e9a", "\u6089\u5c3c", "australia", "sydney", "au"]),
    ("IN", "\u5370\u5ea6", ["\u5370\u5ea6", "\u5b5f\u4e70", "india", "mumbai", "in"]),
    ("TR", "\u571f\u8033\u5176", ["\u571f\u8033\u5176", "\u4f0a\u65af\u5766\u5e03\u5c14", "turkey", "turkiye", "istanbul", "tr"]),
    ("AR", "\u963f\u6839\u5ef7", ["\u963f\u6839\u5ef7", "argentina", "ar"]),
    ("LK", "\u65af\u91cc\u5170\u5361", ["\u65af\u91cc\u5170\u5361", "srilanka", "sri lanka", "lk"]),
    # —— 以下为扩充：覆盖 FLAG_TO_CODE 里其余常见地区，降低落到 OTHER 的比例 ——
    ("IT", "意大利", ["意大利", "米兰", "罗马", "italy", "milano", "milan", "rome", "it"]),
    ("ES", "西班牙", ["西班牙", "马德里", "巴塞罗那", "spain", "madrid", "barcelona", "es"]),
    ("CH", "瑞士", ["瑞士", "苏黎世", "switzerland", "zurich", "geneva", "ch"]),
    ("SE", "瑞典", ["瑞典", "斯德哥尔摩", "sweden", "stockholm", "se"]),
    ("PL", "波兰", ["波兰", "华沙", "poland", "warsaw", "pl"]),
    ("UA", "乌克兰", ["乌克兰", "基辅", "ukraine", "kyiv", "kiev", "ua"]),
    ("VN", "越南", ["越南", "胡志明", "河内", "vietnam", "ho chi minh", "hanoi", "vn"]),
    ("TH", "泰国", ["泰国", "曼谷", "thailand", "bangkok", "th"]),
    ("MY", "马来西亚", ["马来西亚", "吉隆坡", "malaysia", "kuala lumpur", "my"]),
    ("PH", "菲律宾", ["菲律宾", "马尼拉", "philippines", "manila", "ph"]),
    ("ID", "印尼", ["印尼", "印度尼西亚", "雅加达", "indonesia", "jakarta", "id"]),
    ("BR", "巴西", ["巴西", "圣保罗", "brazil", "sao paulo", "br"]),
    ("ZA", "南非", ["南非", "约翰内斯堡", "south africa", "johannesburg", "za"]),
    ("AE", "阿联酋", ["阿联酋", "迪拜", "united arab emirates", "dubai", "uae", "ae"]),
    ("IL", "以色列", ["以色列", "特拉维夫", "israel", "tel aviv", "il"]),
    ("IR", "伊朗", ["伊朗", "德黑兰", "iran", "tehran", "ir"]),
    ("KZ", "哈萨克斯坦", ["哈萨克", "阿拉木图", "kazakhstan", "almaty", "kz"]),
    ("RO", "罗马尼亚", ["罗马尼亚", "布加勒斯特", "romania", "bucharest", "ro"]),
    ("FI", "芬兰", ["芬兰", "赫尔辛基", "finland", "helsinki", "fi"]),
    ("NO", "挪威", ["挪威", "奥斯陆", "norway", "oslo", "no"]),
    ("DK", "丹麦", ["丹麦", "哥本哈根", "denmark", "copenhagen", "dk"]),
    ("IE", "爱尔兰", ["爱尔兰", "都柏林", "ireland", "dublin", "ie"]),
    ("PT", "葡萄牙", ["葡萄牙", "里斯本", "portugal", "lisbon", "pt"]),
    ("CZ", "捷克", ["捷克", "布拉格", "czech", "prague", "cz"]),
    ("AT", "奥地利", ["奥地利", "维也纳", "austria", "vienna", "at"]),
    ("BG", "保加利亚", ["保加利亚", "索非亚", "bulgaria", "sofia", "bg"]),
    ("LT", "立陶宛", ["立陶宛", "维尔纽斯", "lithuania", "vilnius", "lt"]),
    ("LV", "拉脱维亚", ["拉脱维亚", "里加", "latvia", "riga", "lv"]),
    ("EE", "爱沙尼亚", ["爱沙尼亚", "塔林", "estonia", "tallinn", "ee"]),
    ("HU", "匈牙利", ["匈牙利", "布达佩斯", "hungary", "budapest", "hu"]),
    ("GR", "希腊", ["希腊", "雅典", "greece", "athens", "gr"]),
    ("MX", "墨西哥", ["墨西哥", "mexico", "mx"]),
    ("CL", "智利", ["智利", "圣地亚哥", "chile", "santiago", "cl"]),
    ("NZ", "新西兰", ["新西兰", "new zealand", "auckland", "nz"]),
    ("KH", "柬埔寨", ["柬埔寨", "金边", "cambodia", "phnom penh", "kh"]),
    ("BD", "孟加拉", ["孟加拉", "达卡", "bangladesh", "dhaka", "bd"]),
    ("PK", "巴基斯坦", ["巴基斯坦", "卡拉奇", "pakistan", "karachi", "pk"]),
    ("NG", "尼日利亚", ["尼日利亚", "拉各斯", "nigeria", "lagos", "ng"]),
    ("EG", "埃及", ["埃及", "开罗", "egypt", "cairo", "eg"]),
    ("SA", "沙特", ["沙特", "利雅得", "saudi", "riyadh", "sa"]),
    ("QA", "卡塔尔", ["卡塔尔", "多哈", "qatar", "doha", "qa"]),
    ("AM", "亚美尼亚", ["亚美尼亚", "埃里温", "armenia", "yerevan", "am"]),
    ("GE", "格鲁吉亚", ["格鲁吉亚", "第比利斯", "georgia", "tbilisi", "ge"]),
    ("AZ", "阿塞拜疆", ["阿塞拜疆", "巴库", "azerbaijan", "baku", "az"]),
    ("BY", "白俄罗斯", ["白俄罗斯", "明斯克", "belarus", "minsk", "by"]),
    ("SK", "斯洛伐克", ["斯洛伐克", "布拉迪斯拉发", "slovakia", "bratislava", "sk"]),
    ("SI", "斯洛文尼亚", ["斯洛文尼亚", "卢布尔雅那", "slovenia", "ljubljana", "si"]),
    ("HR", "克罗地亚", ["克罗地亚", "萨格勒布", "croatia", "zagreb", "hr"]),
    ("RS", "塞尔维亚", ["塞尔维亚", "贝尔格莱德", "serbia", "belgrade", "rs"]),
    ("CY", "塞浦路斯", ["塞浦路斯", "cyprus", "cy"]),
    ("IS", "冰岛", ["冰岛", "雷克雅未克", "iceland", "reykjavik", "is"]),
    ("LU", "卢森堡", ["卢森堡", "luxembourg", "lu"]),
    ("MT", "马耳他", ["马耳他", "malta", "mt"]),
    ("CR", "哥斯达黎加", ["哥斯达黎加", "costa rica", "cr"]),
    ("PA", "巴拿马", ["巴拿马", "panama", "pa"]),
    ("PE", "秘鲁", ["秘鲁", "利马", "peru", "lima", "pe"]),
    ("CO", "哥伦比亚", ["哥伦比亚", "波哥大", "colombia", "bogota", "co"]),
    ("UY", "乌拉圭", ["乌拉圭", "uruguay", "uy"]),
    ("PY", "巴拉圭", ["巴拉圭", "paraguay", "py"]),
    ("VE", "委内瑞拉", ["委内瑞拉", "venezuela", "ve"]),
    ("MO", "澳门", ["澳门", "macau", "macao", "mo"]),
    ("BE", "比利时", ["比利时", "布鲁塞尔", "belgium", "brussels", "be"]),
    ("MD", "摩尔多瓦", ["摩尔多瓦", "moldova", "md"]),
    ("MN", "蒙古", ["蒙古", "mongolia", "mn"]),
]

REGION_ORDER = ["HK", "TW", "JP", "SG", "US", "KR", "GB", "DE", "NL", "FR", "CA", "AU", "RU", "TR", "IN", "AR", "LK"]

EXTRA_CN = {
    "CH": "\u745e\u58eb", "SE": "\u745e\u5178", "IT": "\u610f\u5927\u5229", "MO": "\u6fb3\u95e8", "TH": "\u6cf0\u56fd",
    "FI": "\u82ac\u5170", "NO": "\u632a\u5a01", "DK": "\u4e39\u9ea6", "IE": "\u7231\u5c14\u5170", "PT": "\u8461\u8404\u7259",
    "ES": "\u897f\u73ed\u7259", "CZ": "\u6377\u514b", "AT": "\u5965\u5730\u5229", "PL": "\u6ce2\u5170", "UA": "\u4e4c\u514b\u5170",
    "RO": "\u7f57\u9a6c\u5c3c\u4e9a", "GR": "\u5e0c\u814a", "HU": "\u5308\u7259\u5229", "BG": "\u4fdd\u52a0\u5229\u4e9a",
    "RS": "\u585e\u5c14\u7ef4\u4e9a", "HR": "\u514b\u7f57\u5730\u4e9a", "SK": "\u65af\u6d1b\u4f10\u514b", "SI": "\u65af\u6d1b\u6587\u5c3c\u4e9a",
    "LT": "\u7acb\u9676\u5b9b", "LV": "\u62c9\u8131\u7ef4\u4e9a", "EE": "\u7231\u6c99\u5c3c\u4e9a", "MD": "\u6469\u5c14\u591a\u74e6",
    "BY": "\u767d\u4fc4\u7f57\u65af", "KZ": "\u54c8\u8428\u514b", "AM": "\u4e9a\u7f8e\u5c3c\u4e9a", "GE": "\u683c\u9c81\u5409\u4e9a",
    "AZ": "\u963f\u585e\u62dc\u7586", "CY": "\u585e\u6d66\u8def\u65af", "IS": "\u51b0\u5c9b", "LU": "\u5362\u68ee\u5821",
    "MT": "\u9a6c\u8033\u4ed6", "AL": "\u963f\u5c14\u5df4\u5c3c\u4e9a", "CN": "\u4e2d\u56fd", "AE": "\u963f\u8054\u914b",
    "IL": "\u4ee5\u8272\u5217", "IR": "\u4f0a\u6717", "SA": "\u6c99\u7279", "QA": "\u5361\u5854\u5c14",
    "VN": "\u8d8a\u5357", "MY": "\u9a6c\u6765\u897f\u4e9a", "PH": "\u83f2\u5f8b\u5bbe",
    "ID": "\u5370\u5c3c", "KH": "\u67ec\u57d4\u5be8", "MN": "\u8499\u53e4", "BD": "\u5b5f\u52a0\u62c9",
    "PK": "\u5df4\u57fa\u65af\u5766", "BR": "\u5df4\u897f", "MX": "\u58a8\u897f\u54e5", "CL": "\u667a\u5229",
    "NZ": "\u65b0\u897f\u5170", "ZA": "\u5357\u975e", "NG": "\u5c3c\u65e5\u5229\u4e9a", "EG": "\u57c3\u53ca",
    "CR": "\u54e5\u65af\u8fbe\u9ece\u52a0", "PA": "\u5df4\u62ff\u9a6c", "PE": "\u79d8\u9c81", "CO": "\u54e5\u4f26\u6bd4\u4e9a",
    "UY": "\u4e4c\u62c9\u572d", "PY": "\u5df4\u62c9\u572d", "VE": "\u59d4\u5185\u745e\u62c9",
    # 新增国旗对应的中文名（这些地区只有国旗识别，无文字匹配规则）
    "BA": "波黑", "BO": "玻利维亚", "BS": "巴哈马", "CU": "古巴", "DO": "多米尼加",
    "EC": "厄瓜多尔", "GT": "危地马拉", "HN": "洪都拉斯", "JM": "牙买加", "ME": "黑山",
    "MK": "北马其顿", "NI": "尼加拉瓜", "SV": "萨尔瓦多", "TT": "特立尼达和多巴哥",
}


def detect_region(name: str) -> str:
    s = name or ""
    for flag, code in FLAG_TO_CODE.items():
        if flag in s:
            return code
    low = s.lower()
    for code, _cn, words in REGION_RULES:
        for w in words:
            if len(w) <= 3 and w.isascii():
                if re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z])", low):
                    return code
            elif w in low:
                return code
    return "OTHER"


def region_label(code: str) -> str:
    if code == "OTHER":
        return "\u5176\u5b83 OTHER"
    for c, cn, _w in REGION_RULES:
        if c == code:
            return f"{cn} {code}"
    cn = EXTRA_CN.get(code)
    return f"{cn} {code}" if cn else code


# ---------------------------------------------------------------- exporters
def clean_name(name: str, i: int) -> str:
    s = "".join(ch for ch in (name or "") if ch.isprintable() and ch not in "\r\n\t")
    # strip URL-breaking characters so clients can PATCH /proxies/<tag> safely
    s = re.sub(r'[#/\\?&=%:@\[\]{}<>"\'`|^~;,*]', ' ', s)
    s = re.sub(r'\s+', ' ', s).strip()
    s = s[:36] or "node"
    return f"{i:03d}-{s}"


def norm_flow(f):
    """Xray accepts xtls-rprx-vision-udp443; sing-box / mihomo only take xtls-rprx-vision."""
    f = (f or "").strip()
    if f.endswith("-udp443"):
        f = f[: -len("-udp443")]
    return f if f == "xtls-rprx-vision" else ""


def sb_transport(n):
    net = (n.get("net") or "tcp").lower()
    if net == "ws":
        h = {"Host": n["host"]} if n.get("host") else {}
        t = {"type": "ws", "path": n.get("path") or "/"}
        if h:
            t["headers"] = h
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": n.get("path") or ""}
    if net == "http":
        return {"type": "http", "host": [n["host"]] if n.get("host") else []}
    if net in ("xhttp", "splithttp"):
        t = {"type": "xhttp", "path": n.get("path") or "/"}
        if n.get("host"):
            t["host"] = n["host"]
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": n.get("path") or "/"}
        if n.get("host"):
            t["host"] = n["host"]
        return t
    return None


def to_singbox(n, tag):
    o = {"tag": tag, "server": n["server"], "server_port": n["port"]}
    t = n["type"]
    if t == "vmess":
        o.update({"type": "vmess", "uuid": n["uuid"], "security": n.get("scy") or "auto", "alter_id": n.get("aid", 0)})
        tr = sb_transport(n)
        if tr:
            o["transport"] = tr
        if n.get("tls"):
            o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"], "insecure": True}
    elif t == "vless":
        o.update({"type": "vless", "uuid": n["uuid"]})
        fl = norm_flow(n.get("flow"))
        if fl:
            o["flow"] = fl
        tr = sb_transport(n)
        if tr:
            o["transport"] = tr
        sec = n.get("security") or "none"
        if sec == "tls":
            o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"], "insecure": True}
        elif sec == "reality":
            o["tls"] = {
                "enabled": True,
                "server_name": n.get("sni") or n["server"],
                "utls": {"enabled": True, "fingerprint": n.get("fp") or "chrome"},
                "reality": {"enabled": True, "public_key": n.get("pbk") or "", "short_id": n.get("sid") or ""},
            }
    elif t == "trojan":
        o.update({"type": "trojan", "password": n["password"]})
        tr = sb_transport(n)
        if tr:
            o["transport"] = tr
        o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"], "insecure": True}
    elif t == "ss":
        o.update({"type": "shadowsocks", "method": n["method"], "password": n["password"]})
    elif t == "hysteria2":
        o.update({"type": "hysteria2", "password": n["password"]})
        o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"], "insecure": True}
    elif t == "anytls":
        o.update({"type": "anytls", "password": n["password"]})
        o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"], "insecure": True}
    elif t == "tuic":
        o.update({"type": "tuic", "uuid": n["uuid"], "password": n["password"],
                  "congestion_control": n.get("congestion_control") or "bbr",
                  "udp_relay_mode": n.get("udp_relay_mode") or "native"})
        o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"],
                    "insecure": True, "alpn": [n.get("alpn") or "h3"]}
    elif t == "shadowtls":
        # shadowtls 必须包一个内层出站；内层 shadowsocks 由 main() 追加为 <tag>-inner
        o.update({"type": "shadowtls", "version": n.get("stls_version", 3),
                  "password": n["stls_password"], "detour": tag + "-inner"})
        o["tls"] = {"enabled": True, "server_name": n.get("stls_host") or n["server"], "insecure": True}
    elif t == "mieru":
        return None  # Mihomo-only，sing-box 不支持
    elif t == "naive":
        o.update({"type": "naive", "username": n["username"], "password": n["password"]})
        o["tls"] = {"enabled": True, "server_name": n.get("sni") or n["server"], "insecure": True}
    elif t == "snell":
        o.update({"type": "snell", "psk": n["psk"], "version": n.get("version", 4)})
    elif t == "wireguard":
        if not n.get("address"):
            return None
        o.update({"type": "wireguard", "private_key": n["private_key"],
                  "peer_public_key": n["peer_public_key"],
                  "local_address": n["address"], "mtu": n.get("mtu", 1400)})
    else:
        return None
    return o


def to_clash(n, name):
    p = {"name": name, "type": n["type"], "server": n["server"], "port": n["port"], "udp": True}
    t = n["type"]
    net = (n.get("net") or "tcp").lower()
    if net == "raw":
        net = "tcp"
    if t == "vmess":
        p.update({"uuid": n["uuid"], "alterId": n.get("aid", 0), "cipher": n.get("scy") or "auto"})
        if n.get("tls"):
            p.update({"tls": True, "servername": n.get("sni") or n["server"], "skip-cert-verify": True})
        p["network"] = net
        if p["network"] == "ws":
            p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
    elif t == "vless":
        p.update({"uuid": n["uuid"], "tls": (n.get("security") or "none") != "none", "servername": n.get("sni") or n["server"]})
        fl = norm_flow(n.get("flow"))
        if fl:
            p["flow"] = fl
        if n.get("security") == "reality":
            p["reality-opts"] = {"public-key": n.get("pbk") or "", "short-id": n.get("sid") or ""}
            p["client-fingerprint"] = n.get("fp") or "chrome"
        elif p["tls"]:
            p["skip-cert-verify"] = True
        p["network"] = net
        if p["network"] == "ws":
            p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
        elif p["network"] == "grpc":
            p["grpc-opts"] = {"grpc-service-name": n.get("path") or ""}
        elif p["network"] in ("xhttp", "splithttp"):
            p["network"] = "xhttp"
            p["xhttp-opts"] = {"path": n.get("path") or "/",
                               "host": n.get("host") or n.get("sni") or n["server"],
                               "mode": "auto"}
    elif t == "trojan":
        p.update({"password": n["password"], "sni": n.get("sni") or n["server"], "skip-cert-verify": True})
        p["network"] = net
        if p["network"] == "ws":
            p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
    elif t == "ss":
        p.update({"cipher": n["method"], "password": n["password"]})
    elif t == "hysteria2":
        p.update({"password": n["password"], "sni": n.get("sni") or n["server"], "skip-cert-verify": True})
    elif t == "anytls":
        p.update({"password": n["password"], "sni": n.get("sni") or n["server"], "skip-cert-verify": True})
    elif t == "tuic":
        p.update({"uuid": n["uuid"], "password": n["password"],
                  "congestion-controller": n.get("congestion_control") or "bbr",
                  "udp-relay-mode": n.get("udp_relay_mode") or "native",
                  "sni": n.get("sni") or n["server"], "skip-cert-verify": True,
                  "alpn": [n.get("alpn") or "h3"]})
    elif t == "shadowtls":
        # mihomo 没有独立 shadowtls 类型，标准做法是 SS + shadow-tls 插件
        p.update({"type": "ss", "cipher": n["method"], "password": n["password"],
                  "plugin": "shadow-tls",
                  "plugin-opts": {"host": n.get("stls_host") or n["server"],
                                  "password": n["stls_password"],
                                  "version": n.get("stls_version", 3)}})
    elif t == "mieru":
        p.update({"username": n["username"], "password": n["password"],
                  "transport": n.get("transport") or "TCP",
                  "multiplexing": n.get("multiplexing") or "MULTIPLEXING_LOW"})
    elif t == "wireguard":
        if not n.get("address"):
            return None
        p.update({"private-key": n["private_key"], "public-key": n["peer_public_key"],
                  "ip": n["address"][0], "mtu": n.get("mtu", 1400)})
        p.pop("udp", None)
    else:
        # naive / snell：mihomo 不支持或 URI 映射不可靠
        return None
    return p


# ---------------------------------------------------------------- main
ADS_URL = "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Singbox.json"


def fetch_ads_rule():
    """Download AWAvenue sing-box rule-set (source format) and flatten it into
    one inline sing-box rule. Inline avoids remote rule-set + http_client issues."""
    try:
        d = json.loads(fetch(ADS_URL))
    except Exception as e:
        print(f"[warn] ads rule fetch failed: {e}", file=sys.stderr)
        return None
    out = {}
    for r in d.get("rules", []):
        for k in ("domain", "domain_suffix", "domain_keyword", "ip_cidr"):
            v = r.get(k)
            if v:
                out.setdefault(k, []).extend(v)
    for k in list(out):
        out[k] = sorted(set(out[k]))
    return out or None


def main() -> int:
    urls = [l.strip() for l in SOURCES.read_text().splitlines() if l.strip() and not l.startswith("#")]
    links = []
    for url in urls:
        try:
            body = maybe_b64(fetch(url))
        except Exception as e:
            print(f"[warn] fetch failed: {url} ({e})", file=sys.stderr)
            continue
        got = [l.strip() for l in body.splitlines() if l.strip().startswith(LINK_PREFIXES)]
        print(f"[src] {url} -> {len(got)} links")
        links.extend(got)

    # dedupe by node identity
    nodes, seen = [], set()
    for link in links:
        n = parse_link(link)
        if not n or n["type"] not in KEEP_TYPES:
            continue
        k = node_key(n)
        if k in seen:
            continue
        seen.add(k)
        n["link"] = link
        nodes.append(n)
    print(f"[dedupe] {len(links)} links -> {len(nodes)} unique nodes")

    # sample + latency test
    random.seed(42)
    if len(nodes) > MAX_TEST:
        nodes = random.sample(nodes, MAX_TEST)

    quic_nodes = [n for n in nodes if n["type"] in UDP_TYPES]
    tcp_nodes = [n for n in nodes if n["type"] not in UDP_TYPES]
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        tcp_lat = list(ex.map(tcp_ping, tcp_nodes))
    quic_lat = quic_ping_batch(quic_nodes)
    alive = [(d, n) for d, n in zip(tcp_lat, tcp_nodes) if d is not None]
    alive += [(d, n) for d, n in zip(quic_lat, quic_nodes) if d is not None]
    print(f"[ping] {len(alive)} alive of {len(nodes)} tested "
          f"(tcp {sum(1 for x in tcp_lat if x is not None)}/{len(tcp_nodes)}, "
          f"quic {sum(1 for x in quic_lat if x is not None)}/{len(quic_nodes)})")
    # 质量优先：先丢慢节点，再按协议配额硬性截断（每协议 200）。
    # 不跨协议补位 —— 某协议不足 200 不会拿其它协议的节点填。
    # 两轮选取：先给每个「真实地区」保底 MIN_PER_REGION 个（免得小地区
    # 一两个节点全死就整组报废），再把剩余名额按协议配额填满。
    # OTHER（识别不出地区）不参与保底，它本来就已经是最大的一类。
    alive = [(d, n) for d, n in alive if d <= LAT_MAX]
    alive.sort(key=lambda x: (proto_rank(x[1]), x[0]))
    per_type, region_cnt, picked, picked_ids = {}, {}, [], set()
    for d, n in alive:  # 第一轮：地区保底
        t = n["type"]
        if per_type.get(t, 0) >= TYPE_QUOTA.get(t, 0):
            continue
        r = detect_region(n.get("name"))
        if r == "OTHER" or region_cnt.get(r, 0) >= MIN_PER_REGION:
            continue
        per_type[t] = per_type.get(t, 0) + 1
        region_cnt[r] = region_cnt.get(r, 0) + 1
        picked.append((d, n))
        picked_ids.add(id(n))
    floor_n = len(picked)
    for d, n in alive:  # 第二轮：协议配额填满
        if id(n) in picked_ids:
            continue
        t = n["type"]
        if per_type.get(t, 0) >= TYPE_QUOTA.get(t, 0):
            continue
        per_type[t] = per_type.get(t, 0) + 1
        picked.append((d, n))
    alive = picked
    print(f"[quota] per-protocol kept: {per_type}")
    print(f"[floor] region floor reserved {floor_n} nodes, "
          f"{len([r for r in region_cnt if region_cnt[r] >= MIN_PER_REGION])} regions "
          f"reached MIN_PER_REGION={MIN_PER_REGION}")

    OUT.mkdir(exist_ok=True)
    if not alive:
        print("[fatal] no alive node, abort", file=sys.stderr)
        return 1

    names, sb_outs, clash_proxies, out_links = [], [], [], []

    # bucket by region; inside a bucket prefer better protocols, then lower latency
    buckets = {}
    for d, n in alive:
        buckets.setdefault(detect_region(n.get("name")), []).append((d, n))
    for r in buckets:
        buckets[r].sort(key=lambda x: (proto_rank(x[1]), x[0]))
    order = [r for r in REGION_ORDER if r in buckets]
    order += sorted(k for k in buckets if k not in REGION_ORDER and k != "OTHER")
    if "OTHER" in buckets:
        order.append("OTHER")
    grouped = [(r, d, n) for r in order for d, n in buckets[r]]

    region_names = {}
    clash_region_names = {}
    type_count = {}
    for i, (r, d, n) in enumerate(grouped, 1):
        name = clean_name(n.get("name"), i)
        sb = to_singbox(n, name)
        cl = to_clash(n, name)
        if not sb and not cl:
            continue
        type_count[n["type"]] = type_count.get(n["type"], 0) + 1
        if sb:
            names.append(name)
            sb_outs.append(sb)
            out_links.append(n["link"])
            region_names.setdefault(r, []).append(name)
            if sb.get("type") == "shadowtls":
                # shadowtls 只是包装层，必须补一个内层 shadowsocks 出站
                sb_outs.append({"type": "shadowsocks", "tag": name + "-inner",
                                "server": n["server"], "server_port": n["port"],
                                "method": n["method"], "password": n["password"]})
        if cl:
            clash_proxies.append(cl)
            clash_region_names.setdefault(r, []).append(name)

    # naive 只有 sing-box 支持、mieru 只有 Mihomo 支持，所以两边地区表分开算
    sb_order = [r for r in order if region_names.get(r)]
    clash_order = [r for r in order if clash_region_names.get(r)]
    print(f"[split] sing-box {len(names)} nodes / {len(sb_order)} regions | "
          f"mihomo {len(clash_proxies)} nodes / {len(clash_order)} regions")
    url = "http://cp.cloudflare.com/generate_204"
    ads_rule = fetch_ads_rule()
    if ads_rule:
        print(f"[ads] inline reject rule: { {k: len(v) for k, v in ads_rule.items()} }")

    def rc(r):
        return "other" if r == "OTHER" else r.lower()

    (OUT / "v2ray-base64.txt").write_text(
        base64.b64encode("\n".join(out_links).encode()).decode() + "\n")

    (OUT / "singbox.json").write_text(json.dumps({
        "log": {"level": "info", "timestamp": True},
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "external_ui": "ui",
                "external_ui_download_url": "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
                "external_ui_download_detour": "direct",
            },
            "cache_file": {"enabled": True},
        },
        "inbounds": [
            {"type": "tun", "address": ["172.19.0.0/30", "fdfe:dcba:9876::0/126"],
             "stack": "mixed", "auto_route": True,
             "platform": {"http_proxy": {"enabled": True, "server": "127.0.0.1", "server_port": 7890}}},
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
        ],
        "dns": {
            "servers": [
                {"tag": "ali", "type": "https", "server": "223.5.5.5"},
                {"tag": "google", "type": "https", "server": "8.8.8.8", "detour": "proxy"},
            ],
            "rules": [],
        },
        "outbounds": [
            {"type": "selector", "tag": "proxy",
             "outbounds": [rc(r) for r in sb_order] + [f"{rc(r)}-auto" for r in sb_order]
                          + ["all-auto", "all", "direct"],
             "default": "all-auto"},
            {"type": "selector", "tag": "GLOBAL",
             "outbounds": ["direct", "proxy"] + [rc(r) for r in sb_order]
                          + [f"{rc(r)}-auto" for r in sb_order],
             "default": "proxy"},
            {"type": "urltest", "tag": "all-auto",
             "outbounds": [f"{rc(r)}-auto" for r in sb_order],
             "url": url, "interval": "1m", "tolerance": 50},
            {"type": "selector", "tag": "all", "outbounds": names},
        ] + [
            {"type": "urltest", "tag": f"{rc(r)}-auto", "outbounds": region_names[r],
             "url": url, "interval": "1m", "tolerance": 50}
            for r in sb_order
        ] + [
            {"type": "selector", "tag": rc(r), "outbounds": region_names[r]}
            for r in sb_order
        ] + sb_outs + [
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": {"server": "ali"},
            "rules": [
                {"action": "sniff"},
                {"type": "logical", "mode": "or",
                 "rules": [{"port": 53}, {"protocol": "dns"}], "action": "hijack-dns"},
            ] + ([dict(ads_rule, action="reject")] if ads_rule else []) + [
                {"ip_is_private": True, "action": "route", "outbound": "direct"},
                {"clash_mode": "Global", "action": "route", "outbound": "GLOBAL"},
                {"clash_mode": "Direct", "action": "route", "outbound": "direct"},
            ],
            "final": "proxy",
        },
    }, ensure_ascii=False, indent=1) + "\n")

    import yaml
    # inline ad rules: remote rule-provider needs a download at load time and
    # fails hard on mobile when raw.githubusercontent.com is unreachable
    clash_ads_rules = []
    if ads_rule:
        clash_ads_rules += [f"DOMAIN,{d},REJECT" for d in ads_rule.get("domain", [])]
        clash_ads_rules += [f"DOMAIN-SUFFIX,{d},REJECT" for d in ads_rule.get("domain_suffix", [])]
        clash_ads_rules += [f"DOMAIN-KEYWORD,{d},REJECT" for d in ads_rule.get("domain_keyword", [])]
        clash_ads_rules += [f"IP-CIDR,{d},REJECT,no-resolve" for d in ads_rule.get("ip_cidr", [])]
        print(f"[ads] clash inline rules: {len(clash_ads_rules)}")
    clash = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local", "+.msftconnecttest.com", "+.msftncsi.com"],
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"],
            "proxy-server-nameserver": ["https://223.5.5.5/dns-query"],
        },
        "proxies": clash_proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select",
             "proxies": ["AUTO"] + [region_label(r) for r in clash_order] + ["DIRECT"]},
            {"name": "AUTO", "type": "url-test", "url": url,
             "interval": 300, "tolerance": 50,
             "proxies": [region_label(r) for r in clash_order]},
        ] + [
            {"name": region_label(r), "type": "url-test", "url": url,
             "interval": 300, "tolerance": 50, "proxies": clash_region_names[r]}
            for r in clash_order
        ],
        "rules": clash_ads_rules + ["MATCH,PROXY"],
    }
    (OUT / "clash.yaml").write_text(yaml.safe_dump(clash, allow_unicode=True, sort_keys=False))

    meta = {"updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "nodes": len(names), "median_ms": sorted(d for d, _ in alive)[len(alive) // 2],
            "regions": {r: len(region_names[r]) for r in sb_order},
            "types": type_count,
            "singbox_nodes": len(names), "singbox_regions": len(sb_order),
            "clash_nodes": len(clash_proxies), "clash_regions": len(clash_order),
            "quota": TYPE_QUOTA}
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(f"[done] {json.dumps(meta)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
