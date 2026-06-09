#!/usr/bin/env python3
"""
Proxy Intelligence & Ranking Engine
Checks proxies against 10+ data sources and ranks by quality.
Usage: python checker.py
"""

import asyncio
import ipaddress
import json as _json
import os
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

import dns.resolver
import httpx
from dotenv import load_dotenv
from rich import box as _box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn

from rich.table import Table
from rich.text import Text

load_dotenv()

# ── API Keys ───────────────────────────────────────────────────────────────────
PROXYCHECK_KEY  = os.getenv("PROXYCHECK_API_KEY", "")
ABUSEIPDB_KEY   = os.getenv("ABUSEIPDB_API_KEY", "")
IPQS_KEY        = os.getenv("IPQS_API_KEY", "")
HONEYPOT_KEY    = os.getenv("HONEYPOT_ACCESS_KEY", "")
VIRUSTOTAL_KEY  = os.getenv("VIRUSTOTAL_API_KEY", "")
IPINFO_KEY      = os.getenv("IPINFO_API_KEY", "")
SCAMALYTICS_KEY      = os.getenv("SCAMALYTICS_API_KEY", "")
SCAMALYTICS_USERNAME = os.getenv("SCAMALYTICS_USERNAME", "")

TIMEOUT          = 15
PROXY_TIMEOUT    = 20
SKIP_VIRUSTOTAL  = True
BATCH_SIZE       = 10

console = Console()

DNS_BLACKLISTS = {
    "Spamhaus":       "zen.spamhaus.org",
    "Barracuda":      "b.barracudacentral.org",
    "SpamCop":        "bl.spamcop.net",
    "SORBS":          "dnsbl.sorbs.net",
    "SURBL":          "multi.surbl.org",
    "DroneBL":        "dnsbl.dronebl.org",
    "StopForumSpam":  "spam.stopforumspam.org",
    "UCEPROTECT":     "dnsbl-1.uceprotect.net",
}

PROXY_LEAK_HEADERS = {
    "via", "x-forwarded-for", "proxy-connection", "x-proxy-id",
    "x-real-ip", "forwarded", "client-ip", "x-client-ip",
    "x-forwarded-host", "x-original-url",
}


# ── Data Classes ───────────────────────────────────────────────────────────────

@dataclass
class Geo:
    country: str = "N/A"
    country_code: str = "N/A"
    continent: str = "N/A"
    continent_code: str = "N/A"
    region: str = "N/A"
    region_code: str = "N/A"
    city: str = "N/A"
    postal: str = "N/A"
    metro_code: str = "N/A"
    lat: float = 0.0
    lon: float = 0.0
    timezone: str = "N/A"
    isp: str = "N/A"
    asn: str = "N/A"
    org: str = "N/A"


@dataclass
class ProxyResult:
    original: str = ""
    ipv4: str = ""
    ipv6: str = "N/A"
    rdns: str = "N/A"
    port: str = ""
    protocol: str = ""
    has_auth: bool = False
    session_type: str = "ROTATING"
    resolved_gateway_ips: List[Tuple[str, str]] = field(default_factory=list)

    alive: bool = False
    tcp_ms: float = 0.0
    http_ms: float = 0.0
    bandwidth_kbs: float = 0.0
    anonymity: str = "N/A"
    ping_reachable: bool = False
    ping_min: float = 0.0
    ping_avg: float = 0.0
    ping_max: float = 0.0
    ping_loss: float = 100.0

    geo_keycdn: Geo = field(default_factory=Geo)
    geo_ipapi: Geo = field(default_factory=Geo)
    geo_ipinfo: Geo = field(default_factory=Geo)
    geo_proxycheck: Geo = field(default_factory=Geo)
    geo_ipqs: Geo = field(default_factory=Geo)
    geo_verdict: str = "N/A"
    geo_consistent: bool = False

    proxycheck: Dict = field(default_factory=dict)
    ipqs: Dict = field(default_factory=dict)
    scamalytics: Dict = field(default_factory=dict)
    abuseipdb: Dict = field(default_factory=dict)
    virustotal: Dict = field(default_factory=dict)

    blacklists: Dict[str, str] = field(default_factory=dict)
    blacklist_hits: int = 0
    blacklist_total: int = 0

    score: float = 0.0
    rank: int = 0
    exit_ip_probed: bool = False
    probe_error: str = ""


# ── Proxy Parser ───────────────────────────────────────────────────────────────

def parse_proxy(line: str) -> Optional[Dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    original = line
    protocol = "http"
    username = ""
    password = ""

    proto_match = re.match(r"^(https?|socks[45]h?)://", line, re.IGNORECASE)
    if proto_match:
        protocol = proto_match.group(1).lower()
        line = line[proto_match.end():]

    auth_at = re.match(r"^([^:@\s]+):([^@\s]*)@(.+)", line)
    if auth_at:
        username = auth_at.group(1)
        password = auth_at.group(2)
        line = auth_at.group(3)

    parts = line.split(":")
    if len(parts) >= 2:
        host = parts[0]
        port = parts[1]
        if len(parts) == 4 and not username:
            username, password = parts[2], parts[3]
        elif len(parts) == 3 and not username:
            username = parts[2]
    elif len(parts) == 1:
        host = parts[0]
        port = "8080"
    else:
        return None

    if not host:
        return None

    is_sticky = bool(re.search(r"(session[-_]?\w+|-sid-|-session-|[_-]sid[_-])", username, re.IGNORECASE)) if username else False

    return {
        "host": host.strip(),
        "port": port.strip(),
        "protocol": protocol,
        "username": username.strip(),
        "password": password.strip(),
        "has_auth": bool(username),
        "session_type": "STICKY" if is_sticky else "ROTATING",
        "original": original,
    }


# ── Network Utilities ──────────────────────────────────────────────────────────

def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def resolve_host(host: str) -> Tuple[str, str]:
    ipv4, ipv6 = "", "N/A"
    loop = asyncio.get_running_loop()

    if is_ip_address(host):
        addr = ipaddress.ip_address(host)
        if addr.version == 4:
            ipv4 = str(addr)
            try:
                res = await asyncio.wait_for(
                    loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None, socket.AF_INET6)),
                    timeout=5.0,
                )
                if res:
                    ipv6 = res[0][4][0]
            except Exception:
                pass
        else:
            ipv6 = str(addr)
    else:
        try:
            res = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None, socket.AF_INET)),
                timeout=5.0,
            )
            if res:
                ipv4 = res[0][4][0]
        except Exception:
            pass
        try:
            res = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None, socket.AF_INET6)),
                timeout=5.0,
            )
            if res:
                ipv6 = res[0][4][0]
        except Exception:
            pass

    return ipv4 or host, ipv6


async def resolve_all_ips(host: str) -> List[Tuple[str, str]]:
    """Return every IP the gateway hostname resolves to, with family label."""
    loop = asyncio.get_running_loop()
    try:
        res = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None)),
            timeout=5.0,
        )
        seen: set = set()
        out: List[Tuple[str, str]] = []
        for info in res:
            ip = info[4][0]
            if ip in seen or ip.startswith("::ffff:"):
                continue
            seen.add(ip)
            family = "IPv6" if info[0] == socket.AF_INET6 else "IPv4"
            out.append((ip, family))
        return out
    except Exception:
        return []


_IPV6_ECHO_FALLBACKS = [
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://ifconfig.co/ip",
    "https://ipv6.ifconfig.me/ip",
]


async def probe_exit_ipv6(proxy_url: str) -> str:
    """Connect through proxy and try multiple endpoints — returns IPv6 exit address if available."""
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=5.0, verify=False) as c:
            for url in _IPV6_ECHO_FALLBACKS:
                try:
                    r = await c.get(url, timeout=5.0)
                    ip = r.text.strip()
                    addr = ipaddress.ip_address(ip)
                    if addr.version == 6 and not ip.startswith("::ffff:"):
                        return ip
                except Exception:
                    continue
    except Exception:
        pass
    return "N/A"


async def reverse_dns(ip: str) -> str:
    try:
        result = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(None, lambda: socket.gethostbyaddr(ip)),
            timeout=5.0,
        )
        return result[0]
    except Exception:
        return "N/A"


async def get_real_ip() -> str:
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get("https://api.ipify.org?format=json")
            return r.json().get("ip", "")
    except Exception:
        return ""


# ── Connectivity Tests ─────────────────────────────────────────────────────────

async def tcp_connect(host: str, port: int) -> Tuple[bool, float]:
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10)
        ms = (time.monotonic() - start) * 1000
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True, round(ms, 1)
    except Exception:
        return False, 0.0


_IP_ECHO_FALLBACKS = [
    # Cloudflare trace — trusted CDN, almost never blocked by proxy providers
    ("https://www.cloudflare.com/cdn-cgi/trace", "cf-trace"),
    ("https://1.1.1.1/cdn-cgi/trace", "cf-trace"),
    # Standard HTTPS IP echo services
    ("https://api.ipify.org?format=json", "json"),
    ("https://api4.ipify.org?format=json", "json"),
    ("https://checkip.amazonaws.com", "text"),
    ("https://icanhazip.com", "text"),
    ("https://ifconfig.me/ip", "text"),
    ("https://ipecho.net/plain", "text"),
    ("https://ip.seeip.org", "text"),
    ("https://api.my-ip.io/ip", "text"),
    # Plain HTTP last
    ("http://api.ipify.org?format=json", "json"),
    ("http://checkip.amazonaws.com", "text"),
    ("http://icanhazip.com", "text"),
]


async def probe_proxy(proxy_url: str, real_ip: str) -> Tuple[bool, float, float, str, str, str]:
    """Single call through proxy — returns (ok, latency_ms, bandwidth_kbs, exit_ip, anonymity, error)."""
    start = time.monotonic()
    errors: List[str] = []
    try:
        async with httpx.AsyncClient(proxy=proxy_url, timeout=PROXY_TIMEOUT, verify=False) as c:
            # Try httpbin first — gives us headers for anonymity detection
            try:
                r = await c.get("https://httpbin.org/get")
                ms = (time.monotonic() - start) * 1000
                bw = (len(r.content) / 1024) / (ms / 1000) if ms > 0 else 0
                if r.status_code < 400:
                    data = r.json()
                    headers = {k.lower(): v for k, v in data.get("headers", {}).items()}
                    origin = data.get("origin", "")
                    exit_ip = origin.split(",")[0].strip()
                    if exit_ip:
                        all_text = str(headers) + origin
                        if real_ip and real_ip in all_text:
                            anonymity = "Transparent"
                        elif any(h in headers for h in PROXY_LEAK_HEADERS):
                            anonymity = "Anonymous"
                        else:
                            anonymity = "Elite"
                        return True, round(ms, 1), round(bw, 2), exit_ip, anonymity, ""
                else:
                    errors.append(f"httpbin HTTP {r.status_code}")
            except Exception as e:
                errors.append(f"httpbin: {type(e).__name__}: {str(e)[:80]}")

            # httpbin failed — fall back to simple IP echo endpoints
            for url, fmt in _IP_ECHO_FALLBACKS:
                try:
                    r = await c.get(url, timeout=12.0)
                    ms = (time.monotonic() - start) * 1000
                    bw = (len(r.content) / 1024) / (ms / 1000) if ms > 0 else 0
                    text = r.text.strip()
                    if fmt == "json":
                        exit_ip = _json.loads(text).get("ip", "")
                    elif fmt == "cf-trace":
                        exit_ip = next((l.split("=", 1)[1] for l in text.splitlines() if l.startswith("ip=")), "")
                    else:
                        exit_ip = text
                    ipaddress.ip_address(exit_ip)
                    return True, round(ms, 1), round(bw, 2), exit_ip, "Elite", ""
                except Exception as e:
                    errors.append(f"{url.split('/')[2]}: {type(e).__name__}: {str(e)[:60]}")
                    continue

            return False, 0.0, 0.0, "", "N/A", " | ".join(errors[-3:])
    except Exception as e:
        return False, 0.0, 0.0, "", "N/A", f"connect: {type(e).__name__}: {str(e)[:100]}"


# ── Ping ───────────────────────────────────────────────────────────────────────

async def ping_ip(ip: str) -> Dict:
    if not ip or ip == "N/A":
        return {"reachable": False, "avg_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "loss": 100.0}
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-c", "3", "-W", "2000", "-q", ip,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await proc.communicate()
        output = stdout.decode()
        loss_m = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
        loss = float(loss_m.group(1)) if loss_m else 100.0
        rtt_m = re.search(r"(\d+\.\d+)/(\d+\.\d+)/(\d+\.\d+)/\d+\.\d+ ms", output)
        if rtt_m and loss < 100:
            return {
                "reachable": True,
                "min_ms": float(rtt_m.group(1)),
                "avg_ms": float(rtt_m.group(2)),
                "max_ms": float(rtt_m.group(3)),
                "loss": loss,
            }
        return {"reachable": False, "avg_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "loss": loss}
    except Exception:
        return {"reachable": False, "avg_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "loss": 100.0}


# ── Geo Checkers ───────────────────────────────────────────────────────────────

async def _keycdn_curl(ip: str) -> Geo:
    proc = await asyncio.create_subprocess_exec(
        "curl", "-s", "--max-time", "10",
        "-H", "User-Agent: keycdn-tools:https://github.com/ifeweb3",
        f"https://tools.keycdn.com/geo.json?host={ip}",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await proc.communicate()
    if not stdout:
        raise ValueError("empty response")
    resp = _json.loads(stdout)
    if resp.get("status") != "success":
        raise ValueError(resp.get("description", "error"))
    d = resp.get("data", {}).get("geo", {})
    if not d:
        raise ValueError("no geo data")
    return Geo(
        country=d.get("country_name", "N/A"),
        country_code=d.get("country_code", "N/A"),
        continent=d.get("continent_name", "N/A"),
        continent_code=d.get("continent_code", "N/A"),
        region=d.get("region_name", "N/A"),
        region_code=d.get("region_code", "N/A"),
        city=d.get("city", "N/A"),
        postal=d.get("postal_code", "N/A"),
        metro_code=str(d.get("metro_code", "N/A")),
        lat=float(d.get("latitude", 0) or 0),
        lon=float(d.get("longitude", 0) or 0),
        timezone=d.get("timezone", "N/A"),
        isp=d.get("isp", "N/A"),
        asn=str(d.get("asn", "N/A")),
        org=d.get("isp", "N/A"),
    )


async def geo_keycdn(ip: str) -> Geo:
    if not ip:
        return Geo()
    try:
        return await _keycdn_curl(ip)
    except Exception:
        pass
    try:
        await asyncio.sleep(1)
        return await _keycdn_curl(ip)
    except Exception:
        return Geo()


_ipapi_sem: Optional[asyncio.Semaphore] = None


async def geo_ipapi(ip: str, client: httpx.AsyncClient) -> Geo:
    global _ipapi_sem
    if _ipapi_sem is None:
        # ip-api.com free tier: 45 req/min — limit concurrency so batches don't blow the cap
        _ipapi_sem = asyncio.Semaphore(3)
    async with _ipapi_sem:
        await asyncio.sleep(0.3)  # gentle throttle — held inside semaphore so it spaces requests
        try:
            r = await client.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,country,countryCode,regionName,region,city,zip,lat,lon,timezone,isp,org,as,query"},
            )
            d = r.json()
            if d.get("status") != "success":
                return Geo()
            return Geo(
                country=d.get("country", "N/A"),
                country_code=d.get("countryCode", "N/A"),
                region=d.get("regionName", "N/A"),
                region_code=d.get("region", "N/A"),
                city=d.get("city", "N/A"),
                postal=d.get("zip", "N/A"),
                lat=float(d.get("lat", 0) or 0),
                lon=float(d.get("lon", 0) or 0),
                timezone=d.get("timezone", "N/A"),
                isp=d.get("isp", "N/A"),
                asn=(d.get("as") or "N/A").split()[0],
                org=d.get("org", "N/A"),
            )
        except Exception:
            return Geo()


async def geo_ipinfo(ip: str, client: httpx.AsyncClient) -> Geo:
    try:
        r = await client.get(f"https://ipinfo.io/{ip}?token={IPINFO_KEY}")
        d = r.json()
        loc = (d.get("loc") or "0,0").split(",")
        cc = d.get("country", "N/A")
        return Geo(
            country=cc,
            country_code=cc,
            region=d.get("region", "N/A"),
            city=d.get("city", "N/A"),
            postal=d.get("postal", "N/A"),
            lat=float(loc[0]) if len(loc) == 2 else 0.0,
            lon=float(loc[1]) if len(loc) == 2 else 0.0,
            timezone=d.get("timezone", "N/A"),
            isp=d.get("org", "N/A"),
            asn=(d.get("org") or "N/A").split()[0],
            org=d.get("org", "N/A"),
        )
    except Exception:
        return Geo()


def check_geo_consensus(geos: List[Geo]) -> Tuple[str, bool]:
    cities = [g.city for g in geos if g.city and g.city != "N/A"]
    if not cities:
        return "UNKNOWN", False
    counts: Dict[str, int] = {}
    for c in cities:
        counts[c] = counts.get(c, 0) + 1
    top = max(counts, key=counts.get)
    agree = counts[top]
    total = len(cities)
    consistent = agree >= max(2, int(total * 0.75))
    verdict = f"CONFIRMED ({agree}/{total} sources agree on {top})" if consistent else f"INCONSISTENT — only {agree}/{total} agree"
    return verdict, consistent


# ── API Checkers ───────────────────────────────────────────────────────────────

async def check_proxycheck(ip: str, client: httpx.AsyncClient) -> Dict:
    try:
        r = await client.get(
            f"https://proxycheck.io/v2/{ip}",
            params={"key": PROXYCHECK_KEY, "vpn": 3, "asn": 1, "risk": 2, "port": 1, "seen": 1},
        )
        raw = r.json()
        d = raw.get(ip) or next(
            (v for k, v in raw.items() if k not in ("status", "node", "query_time") and isinstance(v, dict)),
            {}
        )
        return {
            "is_proxy": d.get("proxy", "no"),
            "is_vpn": d.get("vpn", "no"),
            "type": d.get("type", "N/A"),
            "risk_score": d.get("risk", 0),
            "asn": d.get("asn", "N/A"),
            "provider": d.get("provider", "N/A"),
            "organisation": d.get("organisation", "N/A"),
            "continent": d.get("continent", "N/A"),
            "country": d.get("country", "N/A"),
            "region": d.get("region", "N/A"),
            "city": d.get("city", "N/A"),
            "latitude": d.get("latitude", "N/A"),
            "longitude": d.get("longitude", "N/A"),
            "timezone": d.get("timezone", "N/A"),
            "hostname": d.get("hostname", "N/A"),
            "first_seen": d.get("first_seen", "N/A"),
            "last_seen": d.get("last_seen", "N/A"),
            "anonymous": d.get("anonymous", False),
            "confidence": d.get("confidence", "N/A"),
            "attack_history": d.get("attack_history", {}),
        }
    except Exception:
        return {}


async def check_ipqs(ip: str, client: httpx.AsyncClient) -> Dict:
    try:
        r = await client.get(
            f"https://ipqualityscore.com/api/json/ip/{IPQS_KEY}/{ip}",
            params={"strictness": 1, "allow_public_access_points": "true"},
        )
        d = r.json()
        return {
            "fraud_score": d.get("fraud_score", 0),
            "is_proxy": d.get("proxy", False),
            "is_vpn": d.get("vpn", False),
            "is_tor": d.get("tor", False),
            "active_vpn": d.get("active_vpn", False),
            "active_tor": d.get("active_tor", False),
            "recent_abuse": d.get("recent_abuse", False),
            "bot_status": d.get("bot_status", False),
            "is_crawler": d.get("is_crawler", False),
            "connection_type": d.get("connection_type", "N/A"),
            "abuse_velocity": d.get("abuse_velocity", "N/A"),
            "isp": d.get("ISP", "N/A"),
            "asn": d.get("ASN", "N/A"),
            "host": d.get("host", "N/A"),
            "country": d.get("country_code", "N/A"),
            "city": d.get("city", "N/A"),
            "region": d.get("region", "N/A"),
            "zip_code": d.get("zip_code", "N/A"),
            "latitude": d.get("latitude", "N/A"),
            "longitude": d.get("longitude", "N/A"),
            "timezone": d.get("timezone", "N/A"),
            "mobile": d.get("mobile", False),
        }
    except Exception:
        return {}


async def check_scamalytics(ip: str) -> Dict:
    if not SCAMALYTICS_KEY or not SCAMALYTICS_USERNAME:
        return {"_skip": True}
    try:
        api_node = os.getenv("SCAMALYTICS_API_NODE", "api11")
        url = f"https://{api_node}.scamalytics.com/v3/{SCAMALYTICS_USERNAME}/?key={SCAMALYTICS_KEY}&ip={ip}"
        proc = await asyncio.create_subprocess_exec(
            "curl", "-s", "-L", "--max-time", "12", url,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await proc.communicate()
        body = stdout.decode(errors="replace").strip()
        if not body:
            return {"_error": f"empty response from {api_node}"}
        resp = _json.loads(body)
        sc = resp.get("scamalytics", {})
        if not sc:
            return {"_error": "empty scamalytics key in response"}
        if sc.get("status") == "error":
            return {"_error": sc.get("error", "unknown error")}
        proxy_flags = sc.get("scamalytics_proxy", {})
        return {
            "score": sc.get("scamalytics_score", "N/A"),
            "risk": sc.get("scamalytics_risk", "N/A"),
            "isp_score": sc.get("scamalytics_isp_score", "N/A"),
            "isp_risk": sc.get("scamalytics_isp_risk", "N/A"),
            "is_vpn": proxy_flags.get("is_vpn", "N/A"),
            "is_datacenter": proxy_flags.get("is_datacenter", "N/A"),
            "is_apple_icloud": proxy_flags.get("is_apple_icloud_private_relay", "N/A"),
            "is_amazon_aws": proxy_flags.get("is_amazon_aws", "N/A"),
            "is_google": proxy_flags.get("is_google", "N/A"),
            "is_blacklisted_external": sc.get("is_blacklisted_external", False),
            "external_datasources": sc.get("external_datasources", {}),
        }
    except Exception as e:
        return {"_error": f"parse error: {str(e)[:60]}"}


async def check_abuseipdb(ip: str, client: httpx.AsyncClient) -> Dict:
    try:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        )
        d = r.json().get("data", {})
        return {
            "abuse_confidence": d.get("abuseConfidenceScore", 0),
            "total_reports": d.get("totalReports", 0),
            "distinct_users": d.get("numDistinctUsers", 0),
            "last_reported": d.get("lastReportedAt", "Never"),
            "is_whitelisted": d.get("isWhitelisted", False),
            "usage_type": d.get("usageType", "N/A"),
            "isp": d.get("isp", "N/A"),
            "domain": d.get("domain", "N/A"),
            "is_tor": d.get("isTor", False),
            "blacklisted": int(d.get("abuseConfidenceScore", 0)) > 25,
        }
    except Exception:
        return {}


async def check_virustotal(ip: str, client: httpx.AsyncClient, rate_limiter: asyncio.Semaphore) -> Dict:
    async with rate_limiter:
        try:
            r = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VIRUSTOTAL_KEY},
            )
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total": sum(stats.values()),
                "reputation": attrs.get("reputation", 0),
                "country": attrs.get("country", "N/A"),
                "asn": attrs.get("asn", "N/A"),
                "as_owner": attrs.get("as_owner", "N/A"),
                "blacklisted": stats.get("malicious", 0) > 0,
            }
        except Exception:
            return {}
        finally:
            await asyncio.sleep(15)



# ── DNS Blacklist Checks ───────────────────────────────────────────────────────

def reverse_ip(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


async def dns_blacklist_check(ip: str, name: str, zone: str) -> Tuple[str, str]:
    try:
        query = f"{reverse_ip(ip)}.{zone}"
        await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(None, lambda: dns.resolver.resolve(query, "A")),
            timeout=8.0,
        )
        return name, "BLACKLISTED"
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return name, "CLEAN"
    except Exception:
        return name, "ERROR"


async def check_honeypot(ip: str) -> Tuple[str, str]:
    if not HONEYPOT_KEY:
        return "Project Honey Pot", "NO KEY"
    try:
        query = f"{HONEYPOT_KEY}.{reverse_ip(ip)}.dnsbl.httpbl.org"
        result = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(None, lambda: dns.resolver.resolve(query, "A")),
            timeout=8.0,
        )
        parts = str(result[0]).split(".")
        if len(parts) == 4 and parts[0] == "127":
            t = int(parts[3])
            types = []
            if t & 4:
                types.append("Comment Spammer")
            if t & 2:
                types.append("Harvester")
            if t & 1:
                types.append("Suspicious")
            label = ", ".join(types) if types else "Listed"
            return "Project Honey Pot", f"BLACKLISTED ({label})"
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "Project Honey Pot", "CLEAN"
    except Exception:
        return "Project Honey Pot", "ERROR"
    return "Project Honey Pot", "CLEAN"


# ── Scorer ─────────────────────────────────────────────────────────────────────

def score_proxy(p: ProxyResult) -> float:
    if not p.alive:
        return 0.0

    score = 100.0
    sc_data = p.scamalytics if p.scamalytics and not p.scamalytics.get("_skip") else {}

    # Blacklist hits — each list costs 8 points
    score -= p.blacklist_hits * 8

    # Scamalytics reputation
    sc_val = sc_data.get("score")
    if sc_val not in (None, "N/A"):
        try:
            sc_int = int(sc_val)
            if sc_int > 75:
                score -= 20
            elif sc_int > 40:
                score -= 10
        except Exception:
            pass
    if sc_data.get("is_blacklisted_external"):
        score -= 30

    # ProxyCheck risk score
    pc_risk = p.proxycheck.get("risk_score")
    if pc_risk is not None:
        try:
            pc_int = int(pc_risk)
            if pc_int > 75:
                score -= 20
            elif pc_int > 50:
                score -= 10
        except Exception:
            pass

    # IPQS fraud score
    iq_fraud = p.ipqs.get("fraud_score")
    if iq_fraud is not None:
        try:
            iq_int = int(iq_fraud)
            if iq_int > 75:
                score -= 20
            elif iq_int > 50:
                score -= 10
        except Exception:
            pass

    # AbuseIPDB confidence
    ab_conf = p.abuseipdb.get("abuse_confidence")
    if ab_conf is not None:
        try:
            if int(ab_conf) > 25:
                score -= 10
        except Exception:
            pass

    # Anonymity
    if p.anonymity == "Anonymous":
        score -= 5
    elif p.anonymity == "Transparent":
        score -= 15

    # Latency
    if p.tcp_ms > 1000:
        score -= 5

    return round(max(0.0, score), 1)


# ── Display ────────────────────────────────────────────────────────────────────

def bar(score: float) -> str:
    filled = int(score / 10)
    return "█" * filled + "░" * (10 - filled)


def fmt_bool(val, bad_on_true=True) -> str:
    truthy = val in (True, "yes", "1", 1, "true", "True")
    if bad_on_true:
        return f"[red]YES[/red]" if truthy else f"[green]NO[/green]"
    else:
        return f"[green]YES[/green]" if truthy else f"[red]NO[/red]"


def bl_tag(status: str) -> str:
    if "BLACKLISTED" in status:
        return f"[red]{status}[/red]"
    if status == "CLEAN":
        return f"[green]CLEAN[/green]"
    return f"[yellow]{status}[/yellow]"


def display_summary_table(alive: List[ProxyResult]):
    if not alive:
        return
    t = Table(box=_box.SIMPLE, show_edge=False, header_style="bold", expand=True, padding=(0, 2))
    t.add_column("#",         width=3,  justify="right", style="dim")
    t.add_column("Score",     min_width=18)
    t.add_column("Exit IPv4", min_width=15)
    t.add_column("Exit IPv6", min_width=16)
    t.add_column("Country",   min_width=14)
    t.add_column("City",      min_width=14)
    t.add_column("ISP",       min_width=24)
    t.add_column("TCP",       min_width=7, justify="right")
    t.add_column("BL",        width=4,  justify="center")
    t.add_column("Anon",      min_width=11)

    for p in alive:
        sc   = "green" if p.score >= 75 else "yellow" if p.score >= 50 else "red"
        anc  = {"Elite": "green", "Anonymous": "yellow", "Transparent": "red"}.get(p.anonymity, "white")
        isp     = next((g.isp     for g in [p.geo_keycdn, p.geo_ipapi, p.geo_ipinfo] if g.isp     != "N/A"), "N/A")
        country = next((g.country for g in [p.geo_keycdn, p.geo_ipapi, p.geo_ipinfo] if g.country != "N/A"), "N/A")
        city    = next((g.city    for g in [p.geo_keycdn, p.geo_ipapi, p.geo_ipinfo] if g.city    != "N/A"), "N/A")
        ipv6_s  = (p.ipv6[:14] + "…") if p.ipv6 != "N/A" and len(p.ipv6) > 15 else p.ipv6
        t.add_row(
            str(p.rank),
            Text.from_markup(f"[{sc}]{bar(p.score)}  {p.score:>5}[/{sc}]"),
            p.ipv4,
            Text(ipv6_s, style="dim" if ipv6_s == "N/A" else ""),
            country,
            city,
            isp[:24],
            f"{p.tcp_ms:.0f}ms",
            Text(str(p.blacklist_hits), style="bold red" if p.blacklist_hits else "green"),
            Text.from_markup(f"[{anc}]{p.anonymity}[/{anc}]"),
        )

    console.rule("[bold]LEADERBOARD[/bold]", style="dim")
    console.print(t)


def display_result(p: ProxyResult):
    sc   = "green" if p.score >= 75 else "yellow" if p.score >= 50 else "red"
    stc  = "green" if p.alive else "red"
    anc  = {"Elite": "green", "Anonymous": "yellow", "Transparent": "red"}.get(p.anonymity, "white")

    def kv(key: str, val: str, w: int = 15) -> str:
        return f"  [dim]{key:<{w}}[/dim]{val}"

    def sec(label: str) -> str:
        return f"\n  [bold]{label}[/bold]"

    # ── Header ────────────────────────────────────────────────────────────────
    console.print()
    console.rule(style=sc)
    h = Text()
    h.append(f"  #{p.rank}  ", style=f"bold {sc}")
    h.append(bar(p.score), style=sc)
    h.append(f"  {p.score}/100  ", style=f"bold {sc}")
    h.append("·  ", style="dim")
    h.append("ALIVE" if p.alive else "DEAD", style=f"bold {stc}")
    h.append("  ·  ", style="dim")
    h.append(p.anonymity, style=f"bold {anc}")
    h.append("  ·  ", style="dim")
    h.append(p.original, style="dim")
    console.print(h)
    console.rule(style=sc)
    console.print()

    # ── LEFT: Connectivity + Geo ───────────────────────────────────────────────
    L: List[str] = []
    L.append(sec("CONNECTIVITY"))
    L.append(kv("Exit IPv4",    p.ipv4))
    L.append(kv("Exit IPv6",    p.ipv6))
    L.append(kv("TCP",          f"{p.tcp_ms} ms"))
    L.append(kv("HTTP",         f"{p.http_ms} ms"))
    L.append(kv("Bandwidth",    f"{p.bandwidth_kbs} KB/s"))
    L.append(kv("Protocol",     p.protocol.upper()))
    L.append(kv("Auth",         ("Yes" if p.has_auth else "No") + f"  ·  {p.session_type}"))
    L.append(kv("rDNS",         p.rdns))
    L.append(kv("Anonymity",    f"[{anc}]{p.anonymity}[/{anc}]"))
    if p.ping_reachable:
        L.append(kv("Ping", f"avg {p.ping_avg} ms  (min {p.ping_min} / max {p.ping_max})  loss {p.ping_loss}%"))
    else:
        L.append(kv("Ping", "[dim]blocked (ICMP filtered)[/dim]"))

    if p.resolved_gateway_ips:
        L.append(f"\n  [dim]Gateway IPs ({len(p.resolved_gateway_ips)})[/dim]")
        for gw_ip, gw_fam in p.resolved_gateway_ips:
            L.append(f"  [dim]  {gw_ip}  {gw_fam}[/dim]")

    L.append(sec("GEO INTELLIGENCE"))
    vc = "green" if p.geo_consistent else "yellow"
    L.append(kv("Verdict", f"[{vc}]{p.geo_verdict}[/{vc}]"))
    L.append("")
    for label, g in [("KeyCDN", p.geo_keycdn), ("ip-api.com", p.geo_ipapi), ("IPinfo", p.geo_ipinfo)]:
        region_str = f"{g.region} ({g.region_code})" if g.region_code not in ("N/A", "") and g.region_code != g.region else g.region
        country_str = f"{g.country} ({g.country_code})" if g.country_code not in ("N/A", "") and g.country_code != g.country else g.country
        if g.city != "N/A":
            L.append(f"  [dim]{label:<12}[/dim]{g.city}, {region_str}")
            L.append(f"  [dim]{'':12}[/dim]{country_str}")
            if g.continent != "N/A":
                cont_str = f"{g.continent} ({g.continent_code})" if g.continent_code != "N/A" else g.continent
                L.append(f"  [dim]{'Continent':<12}[/dim][dim]{cont_str}[/dim]")
            if g.postal != "N/A":
                L.append(f"  [dim]{'Postal':<12}[/dim][dim]{g.postal}[/dim]")
            if g.metro_code not in ("N/A", "None"):
                L.append(f"  [dim]{'Metro':<12}[/dim][dim]{g.metro_code}[/dim]")
        else:
            L.append(f"  [dim]{label:<12}[/dim]N/A")
        L.append(f"  [dim]{'ISP':<12}[/dim][dim]{g.isp}[/dim]")
        L.append(f"  [dim]{'ASN':<12}[/dim][dim]{g.asn}[/dim]")
        L.append("")

    # ── RIGHT: API Intelligence ────────────────────────────────────────────────
    R: List[str] = []

    pc = p.proxycheck
    if pc:
        ah = pc.get("attack_history") or {}
        R.append(sec("PROXYCHECK.IO"))
        R.append(kv("Proxy",      fmt_bool(pc.get("is_proxy"))))
        R.append(kv("VPN",        fmt_bool(pc.get("is_vpn"))))
        R.append(kv("Type",       pc.get("type", "N/A")))
        R.append(kv("Risk",       f"{pc.get('risk_score','N/A')}/100"))
        R.append(kv("Confidence", str(pc.get("confidence", "N/A"))))
        R.append(kv("Provider",   pc.get("provider", "N/A")))
        R.append(kv("Location",   f"{pc.get('city','N/A')}, {pc.get('region','N/A')}, {pc.get('country','N/A')}"))
        R.append(kv("ASN",        str(pc.get("asn", "N/A"))))
        R.append(kv("Hostname",   pc.get("hostname", "N/A")))
        R.append(kv("First Seen", pc.get("first_seen", "N/A")))
        R.append(kv("Last Seen",  pc.get("last_seen", "N/A")))
        if ah:
            R.append(kv("Attacks", ", ".join(f"{k}:{v}" for k, v in ah.items())))

    iq = p.ipqs
    if iq:
        fs = int(iq.get("fraud_score", 0))
        fc = "green" if fs < 40 else "yellow" if fs < 70 else "red"
        R.append(sec("IPQUALITYSCORE"))
        R.append(kv("Fraud Score",  f"[{fc}]{fs}/100[/{fc}]"))
        R.append(kv("Proxy",        fmt_bool(iq.get("is_proxy"))))
        R.append(kv("VPN",          fmt_bool(iq.get("is_vpn"))))
        R.append(kv("Tor",          fmt_bool(iq.get("is_tor"))))
        R.append(kv("Mobile",       fmt_bool(iq.get("mobile"))))
        R.append(kv("Recent Abuse", fmt_bool(iq.get("recent_abuse"))))
        R.append(kv("Bot",          fmt_bool(iq.get("bot_status"))))
        R.append(kv("Connection",   iq.get("connection_type", "N/A")))
        R.append(kv("Abuse Vel.",   iq.get("abuse_velocity", "N/A")))
        R.append(kv("ISP",          iq.get("isp", "N/A")))
        R.append(kv("ASN",          str(iq.get("asn", "N/A"))))

    scam = p.scamalytics
    if scam and scam.get("_error"):
        R.append(sec("SCAMALYTICS"))
        R.append(kv("Status", f"[red]{scam['_error']}[/red]"))
    elif scam and not scam.get("_skip"):
        sc_score = scam.get("score", "N/A")
        try:
            sc_col = "green" if int(sc_score) < 40 else "yellow" if int(sc_score) < 75 else "red"
        except Exception:
            sc_col = "white"
        ext_bl  = scam.get("is_blacklisted_external", False)
        ext_c   = "red" if ext_bl else "green"
        R.append(sec("SCAMALYTICS"))
        R.append(kv("Score",      f"[{sc_col}]{sc_score}/100[/{sc_col}]  {scam.get('risk','N/A')}"))
        R.append(kv("ISP Score",  f"{scam.get('isp_score','N/A')}/100  {scam.get('isp_risk','N/A')}"))
        R.append(kv("VPN",        fmt_bool(scam.get("is_vpn"))))
        R.append(kv("Datacenter", fmt_bool(scam.get("is_datacenter"))))
        R.append(kv("Ext BL",     f"[{ext_c}]{'YES' if ext_bl else 'NO'}[/{ext_c}]"))
        ext_src = scam.get("external_datasources", {})
        if ext_src:
            R.append(kv("Sources", ", ".join(f"{k}:{v}" for k, v in ext_src.items())))

    ab = p.abuseipdb
    if ab:
        ab_conf = int(ab.get("abuse_confidence", 0))
        ab_c    = "green" if ab_conf < 25 else "yellow" if ab_conf < 75 else "red"
        R.append(sec("ABUSEIPDB"))
        R.append(kv("Confidence",  f"[{ab_c}]{ab_conf}%[/{ab_c}]"))
        R.append(kv("Reports",     str(ab.get("total_reports", 0))))
        R.append(kv("Last Report", ab.get("last_reported", "Never")))
        R.append(kv("Whitelisted", fmt_bool(ab.get("is_whitelisted"), bad_on_true=False)))
        R.append(kv("Tor Exit",    fmt_bool(ab.get("is_tor"))))
        R.append(kv("Usage",       ab.get("usage_type", "N/A")))
        R.append(kv("ISP",         ab.get("isp", "N/A")))

    if p.probe_error:
        R.append(sec("PROBE FAILURE"))
        R.append(kv("Reason", f"[red]{p.probe_error}[/red]"))

    vt = p.virustotal
    if vt:
        vt_mc = "green" if int(vt.get("malicious", 0)) == 0 else "red"
        R.append(sec("VIRUSTOTAL"))
        R.append(kv("Malicious",  f"[{vt_mc}]{vt.get('malicious',0)}[/{vt_mc}]"))
        R.append(kv("Suspicious", str(vt.get("suspicious", 0))))
        R.append(kv("Total",      str(vt.get("total", 0))))
        R.append(kv("Reputation", str(vt.get("reputation", 0))))

    # ── RENDER two columns ────────────────────────────────────────────────────
    grid = Table.grid(expand=True)
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_row(Text.from_markup("\n".join(L)), Text.from_markup("\n".join(R)))
    console.print(grid)

    # ── BLACKLISTS (full width, 4 columns) ────────────────────────────────────
    console.print()
    console.print("  [bold]BLACKLISTS[/bold]")
    bl_grid = Table.grid(padding=(0, 2), expand=True)
    for _ in range(4):
        bl_grid.add_column(ratio=1)
    bl_items = list(p.blacklists.items())
    for i in range(0, len(bl_items), 4):
        chunk = bl_items[i:i + 4]
        row = [Text.from_markup(f"  [dim]{n:<18}[/dim] {bl_tag(s)}") for n, s in chunk]
        while len(row) < 4:
            row.append(Text(""))
        bl_grid.add_row(*row)
    console.print(bl_grid)

    hits_c   = "green" if p.blacklist_hits == 0 else "red"
    vrd_txt  = "FULLY CLEAN" if p.blacklist_hits == 0 else f"HIT ON {p.blacklist_hits} LIST(S)"
    console.print(f"\n  [dim]verdict[/dim]  [{hits_c}][bold]{p.blacklist_hits}/{p.blacklist_total} — {vrd_txt}[/bold][/{hits_c}]")
    console.print()


# ── Main Processor ─────────────────────────────────────────────────────────────

async def process(proxy_info: Dict, real_ip: str, vt_limiter: asyncio.Semaphore) -> Optional[ProxyResult]:
    host = proxy_info["host"]

    (ipv4, ipv6), gateway_ips = await asyncio.gather(
        resolve_host(host),
        resolve_all_ips(host),
    )
    if not ipv4:
        return None

    p = ProxyResult(
        original=proxy_info["original"],
        ipv4=ipv4,
        ipv6=ipv6,
        port=proxy_info["port"],
        protocol=proxy_info["protocol"],
        has_auth=proxy_info["has_auth"],
        session_type=proxy_info["session_type"],
        resolved_gateway_ips=gateway_ips,
    )

    if proxy_info["has_auth"]:
        u = quote(proxy_info["username"], safe="")
        pw = quote(proxy_info["password"], safe="")
        auth = f"{u}:{pw}@"
    else:
        auth = ""
    proxy_url = f"{proxy_info['protocol']}://{auth}{host}:{proxy_info['port']}"

    try:
        port_int = int(proxy_info["port"])
    except ValueError:
        port_int = 8080

    alive, tcp_ms = await tcp_connect(host, port_int)
    if not alive:
        alive, tcp_ms = await tcp_connect(host, port_int)
    p.alive = alive
    p.tcp_ms = tcp_ms

    if not p.alive:
        return p

    exit_ip = ipv4
    (_, http_ms, bw, discovered_ip, anonymity, probe_err), exit_ipv6 = await asyncio.gather(
        probe_proxy(proxy_url, real_ip),
        probe_exit_ipv6(proxy_url),
    )
    p.http_ms = http_ms
    p.bandwidth_kbs = bw
    p.anonymity = anonymity
    if discovered_ip:
        exit_ip = discovered_ip
        p.ipv4 = exit_ip
        p.exit_ip_probed = True
    else:
        p.exit_ip_probed = False
        p.ipv6 = exit_ipv6
        p.probe_error = probe_err
        p.geo_verdict = "SKIPPED — exit IP unknown (proxy blocked HTTP probe)"
        p.score = 30.0 if p.tcp_ms <= 1000 else 25.0
        return p
    p.ipv6 = exit_ipv6

    p.rdns = await reverse_dns(exit_ip)

    async with httpx.AsyncClient(timeout=TIMEOUT, verify=False) as client:
        tasks = {
            "keycdn":     geo_keycdn(exit_ip),
            "ipapi":      geo_ipapi(exit_ip, client),
            "ipinfo":     geo_ipinfo(exit_ip, client),
            "proxycheck": check_proxycheck(exit_ip, client),
            "ipqs":       check_ipqs(exit_ip, client),
            "scam":       check_scamalytics(exit_ip),
            "abuse":      check_abuseipdb(exit_ip, client),
            "vt":         check_virustotal(exit_ip, client, vt_limiter) if not SKIP_VIRUSTOTAL else asyncio.sleep(0),
            "honeypot":   check_honeypot(exit_ip),
            "ping":       ping_ip(exit_ip),
            **{name: dns_blacklist_check(exit_ip, name, zone) for name, zone in DNS_BLACKLISTS.items()},
        }

        keys = list(tasks.keys())
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        data = dict(zip(keys, results))

    def safe(key):
        v = data.get(key)
        return {} if isinstance(v, Exception) or v is None else v

    for attr, key in [("geo_keycdn","keycdn"), ("geo_ipapi","ipapi"), ("geo_ipinfo","ipinfo")]:
        setattr(p, attr, data[key] if isinstance(data.get(key), Geo) else Geo())
    p.proxycheck    = safe("proxycheck")
    p.ipqs          = safe("ipqs")
    p.scamalytics   = safe("scam")
    p.abuseipdb     = safe("abuse")
    p.virustotal    = safe("vt")

    ping = safe("ping")
    if ping:
        p.ping_reachable = ping.get("reachable", False)
        p.ping_min       = ping.get("min_ms", 0.0)
        p.ping_avg       = ping.get("avg_ms", 0.0)
        p.ping_max       = ping.get("max_ms", 0.0)
        p.ping_loss      = ping.get("loss", 100.0)

    p.geo_proxycheck = Geo(
        country=p.proxycheck.get("country", "N/A"),
        city=p.proxycheck.get("city", "N/A"),
        region=p.proxycheck.get("region", "N/A"),
    )
    p.geo_ipqs = Geo(
        country=p.ipqs.get("country", "N/A"),
        city=p.ipqs.get("city", "N/A"),
        region=p.ipqs.get("region", "N/A"),
    )

    p.geo_verdict, p.geo_consistent = check_geo_consensus([
        p.geo_keycdn, p.geo_ipapi, p.geo_ipinfo, p.geo_proxycheck, p.geo_ipqs
    ])
    if not p.exit_ip_probed:
        p.geo_verdict = "UNVERIFIED — showing gateway IP (proxy blocked HTTP probe)"
        p.geo_consistent = False


    blacklists: Dict[str, str] = {}
    for name in DNS_BLACKLISTS:
        v = data.get(name)
        blacklists[name] = v[1] if isinstance(v, tuple) else "ERROR"

    hp = data.get("honeypot")
    blacklists["Project Honey Pot"] = hp[1] if isinstance(hp, tuple) else "ERROR"

    if p.abuseipdb:
        blacklists["AbuseIPDB"] = "BLACKLISTED" if p.abuseipdb.get("blacklisted") else "CLEAN"
    if p.ipqs:
        blacklists["IPQS"] = "BLACKLISTED" if int(p.ipqs.get("fraud_score", 0)) > 75 else "CLEAN"
    if p.scamalytics.get("_error"):
        blacklists["Scamalytics"] = f"ERROR ({p.scamalytics['_error']})"
    elif p.scamalytics.get("_skip"):
        blacklists["Scamalytics"] = "PENDING (no key)"
    elif p.scamalytics:
        sc_val = p.scamalytics.get("score")
        sc_ext = p.scamalytics.get("is_blacklisted_external", False)
        if sc_ext:
            blacklists["Scamalytics"] = "BLACKLISTED (external)"
        elif sc_val not in (None, "N/A"):
            blacklists["Scamalytics"] = "BLACKLISTED" if int(sc_val) > 75 else "CLEAN"
        else:
            blacklists["Scamalytics"] = "PENDING"
    else:
        blacklists["Scamalytics"] = "PENDING (no key)"
    if p.virustotal:
        blacklists["VirusTotal"] = "BLACKLISTED" if p.virustotal.get("blacklisted") else "CLEAN"

    p.blacklists = blacklists
    p.blacklist_hits = sum(1 for s in blacklists.values() if "BLACKLISTED" in s)
    p.blacklist_total = len(blacklists)
    p.score = score_proxy(p)

    return p


# ── Entry Point ────────────────────────────────────────────────────────────────

async def main():
    console.print(Panel.fit(
        "[bold white]PROXY INTELLIGENCE & RANKING ENGINE[/bold white]\n"
        "[dim]10+ data sources  •  Concurrent checks  •  Ranked by quality[/dim]",
        border_style="cyan",
    ))

    proxy_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxies.txt")
    if not os.path.exists(proxy_file):
        console.print("[red]proxies.txt not found in the same folder as checker.py[/red]")
        return

    with open(proxy_file) as f:
        lines = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]

    if not lines:
        console.print("[red]proxies.txt is empty — paste your proxies and run again.[/red]")
        return

    parsed = [p for p in (parse_proxy(l) for l in lines) if p]

    if not parsed:
        console.print("[red]No valid proxies found in proxies.txt[/red]")
        return

    console.print(f"\n  Proxies loaded:  [bold green]{len(parsed)}[/bold green]")

    real_ip = await get_real_ip()
    vt_limiter = asyncio.Semaphore(1)

    results: List[ProxyResult] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Running checks...", total=len(parsed))

        async def run_one(info: Dict) -> Optional[ProxyResult]:
            r = await process(info, real_ip, vt_limiter)
            progress.advance(task)
            return r

        raw = []
        for i in range(0, len(parsed), BATCH_SIZE):
            batch = parsed[i:i + BATCH_SIZE]
            batch_results = await asyncio.gather(*[run_one(p) for p in batch], return_exceptions=True)
            raw.extend(batch_results)

    for r in raw:
        if isinstance(r, ProxyResult):
            results.append(r)

    alive = sorted([r for r in results if r.alive], key=lambda x: x.score, reverse=True)
    dead  = [r for r in results if not r.alive]

    for i, p in enumerate(alive):
        p.rank = i + 1

    console.print()
    console.print(Panel(
        f"[green]ALIVE: {len(alive)}[/green]   [red]DEAD: {len(dead)}[/red]   TOTAL: {len(results)}",
        title="[bold]RESULTS SUMMARY[/bold]",
        border_style="cyan",
    ))

    display_summary_table(alive)
    console.print()

    for p in alive:
        display_result(p)

    if dead:
        console.print(f"\n[bold red]─── DEAD PROXIES ──────────────────────────────────[/bold red]")
        for p in dead:
            console.print(f"  [red]✗[/red]  {p.original}  [dim]({p.ipv4})[/dim]")

    console.print()
    console.rule("[bold cyan]BEST PROXY TO USE[/bold cyan]")
    if alive:
        best = alive[0]
        console.print(f"\n  [bold]Proxy String:[/bold]  [bold green]{best.original}[/bold green]")
        console.print(f"  [bold]Exit IP:[/bold]       [bold green]{best.ipv4}[/bold green]")
        console.print(f"  [bold]Score:[/bold]         {best.score}/100  |  Anonymity: {best.anonymity}  |  Latency: {best.tcp_ms}ms  |  Blacklists: {best.blacklist_hits}/{best.blacklist_total}")
        console.print(f"\n  [dim](Full report shown as #{best.rank} above)[/dim]")
    else:
        console.print("  [red]No alive proxies found.[/red]")
    console.print()


if __name__ == "__main__":
    asyncio.run(main())
