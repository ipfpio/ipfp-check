# ipfp-check

Lightweight, zero-dependency CLI companion for **[IPFP (ipfp.io)](https://ipfp.io/)** — deterministic IP infrastructure classification (`L1–L5` + `L3Warn`), cross-border BGP broadcast detection (`CA → US`), and pre-purchase `/24` (IPv6 `/48`) residential proxy subnet auditing.

- **Zero black-box fraud scores** — 100% public BGP (RouteViews / RIPE RIS), RIR / RDAP, RPKI ROA, and PeeringDB evidence.
- **Local credential stripping** — paste or pass raw `ip:port:user:pass` / `socks5://user:pass@ip:port` lists; usernames, passwords, and ports are stripped **locally before any network request**.
- **Zero dependencies** — works with plain `curl`, Bash, or Python 3 standard library.

---

## Quick One-Liner (No Install)

Check your current egress IP or any target IP directly in the terminal:

```bash
curl https://ipfp.io
curl https://ipfp.io/1.1.1.1
curl https://ipfp.io/1.1.1.1?json=1
```

Example output:

```text
╭──────────────────────────────────────────────────────────────╮
│  IPFP.IO · Infrastructure Audit · 1.1.1.1                    │
╰──────────────────────────────────────────────────────────────╯
  Grade      L2 · Cloud / Datacenter
  Origin     Global Anycast
  BGP ASN    AS13335 · CLOUDFLARENET - Cloudflare, Inc. (1.1.1.0/24)
  Geo / TZ   US · America/Los_Angeles
  RPKI ROA   Valid
```

---

## Batch `/24` Proxy List Audit (Python 3, Zero Deps)

Strip proxy credentials locally and audit up to 500 unique `/24` (or `/48`) blocks in one shot:

```bash
python3 ipfp_check.py proxies.txt
python3 ipfp_check.py proxies.txt --csv audit.csv
cat proxies.txt | python3 ipfp_check.py -
```

Supported messy input formats (all credentials stripped locally):
- `ip:port:user:pass`
- `socks5://user:pass@ip:port`
- `http://user:pass@ip:port`
- Bare IPv4 / IPv6 addresses or CIDR blocks

### Shell Script (`ipfp-check.sh`)

```bash
chmod +x ipfp-check.sh
./ipfp-check.sh                 # Inspect current egress
./ipfp-check.sh 1.1.1.1         # Inspect single IP
./ipfp-check.sh -f proxies.txt  # Strip credentials locally & batch scan
```

---

## Grading Reference (`L1–L5`)

| Grade | Meaning |
| :--- | :--- |
| **L5** | Native carrier-owned residential broadband ISP (e.g. Comcast, AT&T, Deutsche Telekom, China Telecom) |
| **L4** | Verified commercial licensed residential / Dual-ISP (LOA) |
| **L3** | Clean commercial transit / enterprise backbone |
| **L3Warn** | Reseller LLC shell or unverified third-party sub-allocation |
| **L2** | Public cloud / datacenter / VPS hosting |
| **L1** | Dirty shell or listed on open threat feeds (Spamhaus DROP, FireHOL, Tor) |

---

## Links & Community

- **Web Inspector**: https://ipfp.io/
- **Batch `/24` Scanner (Web UI)**: https://ipfp.io/en/batch
- **Grading Methodology**: https://ipfp.io/en/methodology
- **Telegram Bot (Instant `/check` & Inline Mode)**: [`@ipfp_io_bot`](https://t.me/ipfp_io_bot)
- **Official Telegram Group**: https://t.me/ipfp_official
- **Misclassification Reports & Feedback**: https://github.com/ipfpio/community

---

### 中文快速上手

无需安装脚本即可在终端一行秒查原生家宽与跨国广播：

```bash
curl https://ipfp.io
curl https://ipfp.io/1.1.1.1
```

买前批量扫描代理列表（**账号密码 100% 在本机剥离，绝不发往服务端**）：

```bash
python3 ipfp_check.py proxies.txt --csv audit.csv
```

网页版批量扫雷：https://ipfp.io/zh/batch · 官方群组：https://t.me/ipfp_official · 机器人：`@ipfp_io_bot`
