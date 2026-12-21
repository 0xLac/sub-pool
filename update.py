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

MAX_TEST = 1200      # max candidates to latency-test per run
MAX_KEEP = 150       # max nodes kept in outputs
CONCURRENCY = 96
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
            return {
                "type": "ss",
                "name": frag,
                "server": host,
                "port": port,
                "method": method,
                "password": password,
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


# ---------------------------------------------------------------- exporters
def clean_name(name: str, i: int) -> str:
    s = "".join(ch for ch in (name or "") if ch.isprintable() and ch not in "\r\n\t")
    s = s.replace("|", "/").replace(",", " ").strip()
    s = s[:36] or "node"
    return f"{i:03d}-{s}"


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
        if n.get("flow"):
            o["flow"] = n["flow"]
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
    else:
        return None
    return o


def to_clash(n, name):
    p = {"name": name, "type": n["type"], "server": n["server"], "port": n["port"], "udp": True}
    t = n["type"]
    if t == "vmess":
        p.update({"uuid": n["uuid"], "alterId": n.get("aid", 0), "cipher": n.get("scy") or "auto"})
        if n.get("tls"):
            p.update({"tls": True, "servername": n.get("sni") or n["server"], "skip-cert-verify": True})
        p["network"] = (n.get("net") or "tcp").lower()
        if p["network"] == "ws":
            p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
    elif t == "vless":
        p.update({"uuid": n["uuid"], "tls": (n.get("security") or "none") != "none", "servername": n.get("sni") or n["server"]})
        if n.get("flow"):
            p["flow"] = n["flow"]
        if n.get("security") == "reality":
            p["reality-opts"] = {"public-key": n.get("pbk") or "", "short-id": n.get("sid") or ""}
            p["client-fingerprint"] = n.get("fp") or "chrome"
        elif p["tls"]:
            p["skip-cert-verify"] = True
        p["network"] = (n.get("net") or "tcp").lower()
        if p["network"] == "ws":
            p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
        elif p["network"] == "grpc":
            p["grpc-opts"] = {"grpc-service-name": n.get("path") or ""}
    elif t == "trojan":
        p.update({"password": n["password"], "sni": n.get("sni") or n["server"], "skip-cert-verify": True})
        p["network"] = (n.get("net") or "tcp").lower()
        if p["network"] == "ws":
            p["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n["server"]}}
    elif t == "ss":
        p.update({"cipher": n["method"], "password": n["password"]})
    elif t == "hysteria2":
        p.update({"password": n["password"], "sni": n.get("sni") or n["server"], "skip-cert-verify": True})
    else:
        return None
    return p


# ---------------------------------------------------------------- main
def main() -> int:
    urls = [l.strip() for l in SOURCES.read_text().splitlines() if l.strip() and not l.startswith("#")]
    links = []
    for url in urls:
        try:
            body = maybe_b64(fetch(url))
        except Exception as e:
            print(f"[warn] fetch failed: {url} ({e})", file=sys.stderr)
            continue
        got = [l.strip() for l in body.splitlines() if l.strip().startswith(
            ("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://"))]
        print(f"[src] {url} -> {len(got)} links")
        links.extend(got)

    # dedupe by node identity
    nodes, seen = [], set()
    for link in links:
        n = parse_link(link)
        if not n:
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

    with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        lat = list(ex.map(tcp_ping, nodes))

    alive = [(d, n) for d, n in zip(lat, nodes) if d is not None]
    alive.sort(key=lambda x: x[0])
    alive = alive[:MAX_KEEP]
    print(f"[ping] {len(alive)} alive of {len(nodes)} tested")

    OUT.mkdir(exist_ok=True)
    if not alive:
        print("[fatal] no alive node, abort", file=sys.stderr)
        return 1

    names, sb_outs, clash_proxies, out_links = [], [], [], []
    for i, (d, n) in enumerate(alive, 1):
        name = clean_name(n.get("name"), i)
        sb = to_singbox(n, name)
        cl = to_clash(n, name)
        if not sb or not cl:
            continue
        names.append(name)
        sb_outs.append(sb)
        clash_proxies.append(cl)
        out_links.append(n["link"])

    (OUT / "v2ray-base64.txt").write_text(
        base64.b64encode("\n".join(out_links).encode()).decode() + "\n")

    (OUT / "singbox.json").write_text(json.dumps({
        "log": {"level": "info", "timestamp": True},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": sb_outs + [
            {"type": "selector", "tag": "proxy", "outbounds": names + ["direct"], "default": names[0]},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "proxy", "auto_detect_interface": True},
    }, ensure_ascii=False, indent=1) + "\n")

    import yaml
    clash = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": clash_proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["AUTO"] + names[:30] + ["DIRECT"]},
            {"name": "AUTO", "type": "url-test", "url": "http://www.gstatic.com/generate_204",
             "interval": 300, "tolerance": 50, "proxies": names},
        ],
        "rules": ["MATCH,PROXY"],
    }
    (OUT / "clash.yaml").write_text(yaml.safe_dump(clash, allow_unicode=True, sort_keys=False))

    meta = {"updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "nodes": len(names), "median_ms": alive[len(alive) // 2][0]}
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(f"[done] {json.dumps(meta)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
