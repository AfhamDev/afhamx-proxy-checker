#!/usr/bin/env python3
"""
afhamx-proxy-checker - Proxy health, latency percentile, TLS, and sticky-session verifier.
Supports HTTP, HTTPS, and SOCKS5 proxies, list files, or direct AfhamXProxies gateway testing.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import secrets
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


DEFAULT_HOST = "direct.afhamxproxies.xyz"
DEFAULT_PORT = 14680


def normalize_proxy(line: str) -> str:
    s = line.strip()
    if not s or s.startswith("#"):
        return ""
    if "://" in s:
        return s
    parts = s.split(":")
    if len(parts) == 4:
        host, port, user, pwd = parts
        return f"http://{user}:{pwd}@{host}:{port}"
    if len(parts) == 2:
        return f"http://{s}"
    return ""


def build_afhamx_proxy(
    api_key: str,
    pool: str = "resi",
    country: str = "rand",
    state: str = "",
    city: str = "",
    session: str = "",
    hold: str = "30m",
    rotate: bool = False,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    protocol: str = "http",
) -> str:
    user = f"customer-{pool.lower()}-country-{country.lower()}"
    if state.strip():
        user += f"-state-{state.strip().lower().replace(' ', '_')}"
    if city.strip():
        user += f"-city-{city.strip().lower().replace(' ', '')}"
    if rotate:
        user += "-rotate"
    else:
        sid = (session or secrets.token_hex(4)).replace("-", "").replace("_", "")[:16]
        user += f"-sessid_{sid}-hold{hold}"
    scheme = "socks5h" if protocol.lower() == "socks5" else "http"
    return f"{scheme}://{user}:{api_key}@{host}:{port}"


def _socks5_connect(proxy_host: str, proxy_port: int, target_host: str, target_port: int, username: str | None, password: str | None, timeout: float) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    methods = b"\x00\x02" if username is not None else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    rep = sock.recv(2)
    if len(rep) < 2 or rep[0] != 5 or rep[1] == 0xFF:
        sock.close()
        raise ConnectionError("SOCKS5 handshake rejected")
    if rep[1] == 2:
        u = (username or "").encode()
        p = (password or "").encode()
        sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        auth_rep = sock.recv(2)
        if len(auth_rep) < 2 or auth_rep[1] != 0:
            sock.close()
            raise PermissionError("SOCKS5 authentication failed")
    host_b = target_host.encode("idna")
    req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + target_port.to_bytes(2, "big")
    sock.sendall(req)
    hdr = sock.recv(4)
    if len(hdr) < 4 or hdr[1] != 0:
        sock.close()
        raise ConnectionError(f"SOCKS5 connect failed (code={hdr[1] if len(hdr) >= 2 else '?'})")
    atyp = hdr[3]
    if atyp == 1:
        sock.recv(4)
    elif atyp == 3:
        ln = sock.recv(1)[0]
        sock.recv(ln)
    elif atyp == 4:
        sock.recv(16)
    sock.recv(2)
    return sock


def check_once(proxy_url: str, target_url: str, timeout: float = 10.0, check_exit: bool = True) -> dict[str, Any]:
    parsed = urlparse(proxy_url)
    scheme = (parsed.scheme or "http").lower()
    t0 = time.perf_counter()

    if scheme.startswith("socks5"):
        t_parsed = urlparse(target_url)
        thost = t_parsed.hostname or "ipwho.is"
        tport = t_parsed.port or (443 if t_parsed.scheme == "https" else 80)
        path = (t_parsed.path or "/") + (f"?{t_parsed.query}" if t_parsed.query else "")
        try:
            sock = _socks5_connect(
                parsed.hostname or "",
                parsed.port or 1080,
                thost,
                tport,
                parsed.username,
                parsed.password,
                timeout,
            )
            if t_parsed.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=thost)
            req_bytes = f"GET {path} HTTP/1.1\r\nHost: {thost}\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".encode()
            sock.sendall(req_bytes)
            ttfb_ms = int((time.perf_counter() - t0) * 1000)
            chunks = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
            sock.close()
            total_ms = int((time.perf_counter() - t0) * 1000)
            raw = b"".join(chunks).decode("utf-8", errors="replace")
            head, _, body = raw.partition("\r\n\r\n")
            status = int(head.splitlines()[0].split()[1]) if head else 0
            ip, cc = "", ""
            if check_exit and body.strip().startswith("{"):
                d = json.loads(body)
                ip = d.get("ip") or d.get("query") or ""
                cc = (d.get("country_code") or d.get("countryCode") or "").upper()
            return {"proxy": proxy_url, "alive": 200 <= status < 400, "status": status, "ttfb_ms": ttfb_ms, "total_ms": total_ms, "ip": ip, "country": cc}
        except ssl.SSLError as exc:
            return {"proxy": proxy_url, "alive": False, "status": 0, "error": f"tls_error: {exc.reason}"}
        except Exception as exc:
            return {"proxy": proxy_url, "alive": False, "status": 0, "error": str(exc)[:90]}

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    try:
        req = urllib.request.Request(target_url, headers={"User-Agent": "curl/8.5.0"})
        with opener.open(req, timeout=timeout) as resp:
            ttfb_ms = int((time.perf_counter() - t0) * 1000)
            body = resp.read().decode("utf-8", errors="replace")
            total_ms = int((time.perf_counter() - t0) * 1000)
            status = resp.status
        ip, cc = "", ""
        if check_exit and body.strip().startswith("{"):
            d = json.loads(body)
            ip = d.get("ip") or d.get("query") or ""
            cc = (d.get("country_code") or d.get("countryCode") or "").upper()
        return {"proxy": proxy_url, "alive": True, "status": status, "ttfb_ms": ttfb_ms, "total_ms": total_ms, "ip": ip, "country": cc}
    except ssl.SSLError as exc:
        return {"proxy": proxy_url, "alive": False, "status": 0, "error": f"tls_error: {exc.reason}"}
    except urllib.error.HTTPError as exc:
        return {"proxy": proxy_url, "alive": False, "status": exc.code, "error": f"http_{exc.code}"}
    except Exception as exc:
        return {"proxy": proxy_url, "alive": False, "status": 0, "error": str(exc)[:90]}


def percentile(values: list[int], pct: float) -> int:
    if not values:
        return 0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil((pct / 100.0) * len(s)) - 1))
    return s[idx]


def summarize(results: list[dict[str, Any]], expect_sticky: bool = False) -> dict[str, Any]:
    total = len(results)
    ok = [r for r in results if r.get("alive")]
    ttfbs = [r["ttfb_ms"] for r in ok if "ttfb_ms" in r]
    totals = [r["total_ms"] for r in ok if "total_ms" in r]
    statuses = Counter(r.get("status", 0) for r in results if r.get("status"))
    ips = Counter(r["ip"] for r in ok if r.get("ip"))
    countries = Counter(r["country"] for r in ok if r.get("country"))
    rate = (len(ok) / total * 100.0) if total else 0.0
    sticky_ok = (len(ips) == 1 and len(ok) > 0) if expect_sticky else None

    return {
        "total": total,
        "alive": len(ok),
        "success_rate": round(rate, 1),
        "ttfb_ms": {
            "avg": int(sum(ttfbs) / len(ttfbs)) if ttfbs else 0,
            "p50": percentile(ttfbs, 50),
            "p90": percentile(ttfbs, 90),
            "p99": percentile(ttfbs, 99),
            "max": max(ttfbs) if ttfbs else 0,
        },
        "total_ms": {
            "avg": int(sum(totals) / len(totals)) if totals else 0,
            "p50": percentile(totals, 50),
            "p90": percentile(totals, 90),
            "p99": percentile(totals, 99),
            "max": max(totals) if totals else 0,
        },
        "statuses": dict(statuses),
        "unique_ips": len(ips),
        "ips": dict(ips),
        "countries": dict(countries),
        "sticky_ok": sticky_ok,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify HTTP/HTTPS/SOCKS5 proxies for success rate, TTFB percentiles, TLS validity, and sticky sessions.")
    parser.add_argument("target", nargs="?", help="Proxy string or file path (optional when AFHAMX_API_KEY / --api-key is set)")
    parser.add_argument("-t", "--threads", type=int, default=25, help="Concurrent workers (default: 25)")
    parser.add_argument("-c", "--count", type=int, default=1, help="Requests per proxy or gateway sample count (default: 1)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10.0)")
    parser.add_argument("--url", default="https://ipwho.is/", help="Target URL to probe (default: https://ipwho.is/)")
    parser.add_argument("--api-key", default=os.environ.get("AFHAMX_API_KEY", ""), help="AfhamXProxies API key (or AFHAMX_API_KEY env)")
    parser.add_argument("--pool", default="resi", choices=["resi", "mobile", "dc"], help="AfhamXProxies pool (default: resi)")
    parser.add_argument("--country", default="rand", help="ISO country code or rand (default: rand)")
    parser.add_argument("--state", default="", help="Optional US state")
    parser.add_argument("--city", default="", help="Optional city")
    parser.add_argument("--session", default="", help="Sticky session ID (enables sticky check when --count > 1)")
    parser.add_argument("--hold", default="30m", help="Sticky session TTL (default: 30m)")
    parser.add_argument("--rotate", action="store_true", help="Use per-request IP rotation in AfhamX mode")
    parser.add_argument("--protocol", default="http", choices=["http", "socks5"], help="Gateway protocol (default: http)")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Gateway host")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Gateway port")
    parser.add_argument("--min-success", type=float, default=1.0, help="Minimum success percentage to exit 0 (default: 1.0)")
    parser.add_argument("-o", "--out", help="Write working proxies to output file")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    jobs: list[str] = []
    if args.target:
        p = Path(args.target)
        if p.is_file():
            raw_lines = [l.strip() for l in p.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip() and not l.strip().startswith("#")]
            for l in raw_lines:
                norm = normalize_proxy(l)
                if norm:
                    jobs.extend([norm] * max(1, args.count))
        else:
            norm = normalize_proxy(args.target)
            if norm:
                jobs.extend([norm] * max(1, args.count))
    elif args.api_key:
        sid = args.session or ("" if args.rotate else secrets.token_hex(4))
        for _ in range(max(1, args.count)):
            jobs.append(build_afhamx_proxy(
                api_key=args.api_key, pool=args.pool, country=args.country,
                state=args.state, city=args.city, session=sid, hold=args.hold,
                rotate=args.rotate, host=args.host, port=args.port, protocol=args.protocol,
            ))
    else:
        parser.error("Provide a proxy/file target or set --api-key / AFHAMX_API_KEY")

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(args.threads, len(jobs)))) as pool:
        futs = [pool.submit(check_once, job, args.url, args.timeout, True) for job in jobs]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            results.append(res)
            if not args.json and len(jobs) <= 200:
                if res["alive"]:
                    print(f"[OK]   {res['total_ms']}ms | HTTP {res['status']} | {res.get('country') or '-'} | {res.get('ip') or '-'}")
                else:
                    print(f"[FAIL] {res.get('error')}")

    report = summarize(results, expect_sticky=bool(args.session and args.count > 1 and not args.rotate))

    if args.out:
        alive_proxies = list(dict.fromkeys(r["proxy"] for r in results if r.get("alive")))
        Path(args.out).write_text("\n".join(alive_proxies) + ("\n" if alive_proxies else ""), encoding="utf-8")

    if args.json:
        print(json.dumps({"summary": report, "results": results}, indent=2))
    else:
        t = report["total_ms"]
        fb = report["ttfb_ms"]
        st_str = " ".join(f"{k}x{v}" for k, v in sorted(report["statuses"].items())) or "-"
        cc_str = " ".join(f"{k}x{v}" for k, v in sorted(report["countries"].items())) or "-"
        print()
        print(f"Success rate:      {report['alive']}/{report['total']} ({report['success_rate']}%)")
        print(f"TTFB:              avg {fb['avg']}ms  p50 {fb['p50']}ms  p90 {fb['p90']}ms  p99 {fb['p99']}ms  max {fb['max']}ms")
        print(f"Total time:        avg {t['avg']}ms  p50 {t['p50']}ms  p90 {t['p90']}ms  p99 {t['p99']}ms  max {t['max']}ms")
        print(f"Status codes:      {st_str}")
        print(f"Exit IPs:          {report['unique_ips']} unique")
        print(f"Exit countries:    {cc_str}")
        if report["sticky_ok"] is not None:
            print(f"Sticky session:    {'PASS' if report['sticky_ok'] else 'FAIL'}")

    return 0 if report["success_rate"] >= args.min_success else 1


if __name__ == "__main__":
    raise SystemExit(main())
