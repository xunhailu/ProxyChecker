# ProxyChecker

Residential proxy intelligence and ranking engine. Checks proxies against 10+ data sources concurrently and ranks them by cleanliness score so you always know which proxy to use.

## What it does

- Discovers the real exit IP (IPv4 + IPv6) by connecting through each proxy
- Checks every IP against DNS blacklists, fraud databases, and abuse reports
- Pulls geo data from 5 independent sources and flags inconsistencies
- Scores each proxy on a 0–100 penalty-based system
- Ranks all proxies and recommends the best one to use

## Data sources

| Source | What it checks |
|---|---|
| ProxyCheck.io | Proxy type, risk score, first/last seen |
| IPQualityScore | Fraud score, bot/VPN/Tor flags |
| Scamalytics | IP reputation, ISP score, external blacklists |
| AbuseIPDB | Abuse reports and confidence score |
| KeyCDN | Geo location |
| ip-api.com | Geo location |
| IPinfo | Geo location |
| Spamhaus | DNS blacklist |
| Barracuda | DNS blacklist |
| SpamCop | DNS blacklist |
| SORBS | DNS blacklist |
| SURBL | DNS blacklist |
| DroneBL | DNS blacklist |
| StopForumSpam | DNS blacklist |
| UCEPROTECT | DNS blacklist |
| Project Honey Pot | DNS blacklist |

## Scoring

Proxies start at 100 and lose points for:

- Each DNS blacklist hit — **-8 pts**
- High Scamalytics score (>75) — **-20 pts**
- External blacklist flag — **-30 pts**
- High IPQS fraud score (>75) — **-20 pts**
- High AbuseIPDB confidence (>25%) — **-10 pts**
- Transparent anonymity — **-15 pts**
- High latency (>1000ms) — **-5 pts**

## Setup

**Install dependencies:**
```
pip3 install httpx[socks] dnspython python-dotenv rich
```

**Add your proxies** to `proxies.txt`, one per line. Supported formats:
```
host:port
host:port:username:password
username:password@host:port
http://username:password@host:port
socks5://username:password@host:port
```

**Add your API keys** to `.env`:
```
PROXYCHECK_API_KEY=
ABUSEIPDB_API_KEY=
IPQS_API_KEY=
HONEYPOT_ACCESS_KEY=
IPINFO_API_KEY=
SCAMALYTICS_USERNAME=
SCAMALYTICS_API_KEY=
```

## Usage

```
python3 checker.py
```

See `INSTRUCTIONS.txt` for a full walkthrough.
