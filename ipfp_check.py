#!/usr/bin/env python3
"""
ipfp-check: Zero-dependency local proxy credential stripper & /24 subnet auditor for https://ipfp.io
Strips all proxy usernames, passwords, and ports locally in memory before querying IPFP.
"""
import argparse
import csv
import ipaddress
import json
import re
import sys
import urllib.error
import urllib.request

API_SCAN_URL = "https://ipfp.io/v1/scan"
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
IPV6_RE = re.compile(r"\b[0-9a-fA-F:]{3,39}(?:/\d{1,3})?\b")


def extract_clean_targets(raw_text: str) -> list[str]:
    """Extract only bare IPv4/IPv6 addresses or CIDRs; discard all user:pass credentials locally."""
    targets = []
    seen = set()
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip scheme & userinfo (e.g. socks5://user:pass@1.2.3.4:1080 -> 1.2.3.4:1080)
        if "@" in line:
            line = line.rsplit("@", 1)[-1]
        matched = False
        for m in IPV4_RE.findall(line):
            try:
                ipaddress.ip_network(m, strict=False)
                if m not in seen:
                    seen.add(m)
                    targets.append(m)
                matched = True
                break
            except ValueError:
                pass
        if matched:
            continue
        for m in IPV6_RE.findall(line):
            if ":" not in m:
                continue
            try:
                ipaddress.ip_network(m, strict=False)
                if m not in seen:
                    seen.add(m)
                    targets.append(m)
                break
            except ValueError:
                pass
    return targets


def run_scan(targets: list[str], offline_only: bool = True, api_key: str = "") -> dict:
    payload = json.dumps({
        "text": "\n".join(targets),
        "offline_only": offline_only,
    }).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "ipfp-check/1.0 (+https://github.com/ipfpio/ipfp-check)",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(API_SCAN_URL, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit IPs or proxy lists via ipfp.io (credentials stripped locally).")
    parser.add_argument("input", help="File path containing IPs/proxies, or '-' to read from stdin")
    parser.add_argument("--csv", dest="csv_path", help="Optional CSV export file path")
    parser.add_argument("--json", action="store_true", help="Output raw JSON response")
    parser.add_argument("--live", action="store_true", help="Enable live RDAP lookup (requires --api-key)")
    parser.add_argument("--api-key", default="", help="Optional IPFP API key for live RDAP quota")
    args = parser.parse_args()

    raw = sys.stdin.read() if args.input == "-" else open(args.input, "r", encoding="utf-8", errors="ignore").read()
    targets = extract_clean_targets(raw)
    if not targets:
        print("No valid IPv4/IPv6 addresses found in input.", file=sys.stderr)
        return 1

    print(f"[ipfp-check] Stripped credentials locally -> {len(targets)} unique target(s)...", file=sys.stderr)
    try:
        data = run_scan(targets[:500], offline_only=not args.live, api_key=args.api_key)
    except urllib.error.HTTPError as e:
        print(f"API error HTTP {e.code}: {e.read().decode('utf-8', 'ignore')[:200]}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0

    reports = data.get("reports") or []
    print(f"\nSummary: {data.get('total_inputs', 0)} inputs -> {data.get('unique_prefixes', 0)} unique /24 (/48) blocks | Grades: {data.get('grade_counts', {})}\n")
    print(f"{'PREFIX':<20} {'GRADE':<7} {'ORIGIN':<22} {'ASN':<10} {'NETWORK / ORG'}")
    print("-" * 92)
    rows = []
    for r in reports:
        bgp = r.get("bgp") or {}
        geo = r.get("geo") or {}
        origin = geo.get("origin_status") or "unknown"
        route = geo.get("broadcast_route") or ""
        origin_disp = f"{origin} ({route})" if route else origin
        asn = f"AS{bgp['asn']}" if bgp.get("asn") else "-"
        org = (bgp.get("asn_name") or "Unknown")[:36]
        print(f"{r.get('group_prefix', r.get('probe_ip', '')):<20} {r.get('grade', ''):<7} {origin_disp:<22} {asn:<10} {org}")
        rows.append({
            "probe_ip": r.get("probe_ip", ""),
            "group_prefix": r.get("group_prefix", ""),
            "duplicates": r.get("duplicate_count_in_batch", 1),
            "grade": r.get("grade", ""),
            "origin_status": origin,
            "broadcast_route": route,
            "asn": asn,
            "asn_name": bgp.get("asn_name", ""),
            "country": geo.get("recommended_country", ""),
            "timezone": geo.get("recommended_timezone", ""),
        })

    if args.csv_path:
        with open(args.csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["probe_ip", "grade"])
            writer.writeheader()
            writer.writerows(rows)
        print(f"\nExported CSV -> {args.csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
