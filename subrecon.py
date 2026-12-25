#!/usr/bin/env python3
"""
subrecon - subdomain enumeration for authorised recon.

Two modes that can be combined:
  * passive  - pulls every hostname the certificate transparency logs know about
               for a domain (crt.sh), no packets sent to the target.
  * active   - resolves a wordlist against the domain's DNS.

No third-party dependencies: Python 3.8+ standard library only.

Use only on domains you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import uuid
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = "subrecon/1.0 (+authorised security testing)"
CRT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CERTSPOTTER_URL = ("https://api.certspotter.com/v1/issuances?domain={domain}"
                   "&include_subdomains=true&expand=dns_names")

DEFAULT_WORDLIST = """www mail api dev staging test blog shop admin vpn git ci cdn app
portal support docs status m static assets login auth db sql backup old new beta demo
files media img download upload ns1 ns2 smtp ftp webmail intranet dashboard monitor
grafana jenkins wiki help careers""".split()


def _get_json(url: str, timeout: int, tries: int = 3) -> object | None:
    """GET a URL as JSON with a couple of retries; crt.sh is often 502."""
    for attempt in range(1, tries + 1):
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:
            print(f"[!] attempt {attempt}/{tries} failed: {exc}", file=sys.stderr)
            time.sleep(2 * attempt)
    return None


def _clean(names, domain: str) -> set[str]:
    out = set()
    for name in names:
        name = name.strip().lower().lstrip("*.")
        if name.endswith(domain) and "@" not in name and " " not in name and name != domain:
            out.add(name)
    return out


def passive_crt(domain: str, timeout: int = 40) -> set[str]:
    """Hostnames for domain from certificate transparency: crt.sh, then Cert Spotter."""
    url = CRT_URL.format(domain=urllib.parse.quote(domain, safe=""))
    payload = _get_json(url, timeout)
    if isinstance(payload, list):
        names = set()
        for entry in payload:
            names.update(str(entry.get("name_value", "")).splitlines())
        cleaned = _clean(names, domain)
        if cleaned:
            return cleaned
        print("[!] crt.sh returned no names, trying Cert Spotter", file=sys.stderr)

    payload = _get_json(CERTSPOTTER_URL.format(domain=urllib.parse.quote(domain, safe="")), timeout)
    names = set()
    if isinstance(payload, list):
        for entry in payload:
            names.update(entry.get("dns_names", []))
    return _clean(names, domain)


def resolve(host: str) -> list[str]:
    """Resolve a hostname to its IPv4 addresses (empty list on failure)."""
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)})
    except socket.gaierror:
        return []


def wildcard_ips(domain: str) -> set[str]:
    """Detect a wildcard DNS record: a random label that still resolves."""
    probe = f"wildcard-check-{uuid.uuid4().hex[:12]}.{domain}"
    return set(resolve(probe))


def load_wordlist(path: str | None) -> list[str]:
    if not path:
        return DEFAULT_WORDLIST
    with open(path, encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Enumerate subdomains passively (crt.sh) and actively (DNS wordlist).",
        epilog="Only use against domains you own or have written permission to test.",
    )
    parser.add_argument("-d", "--domain", required=True, help="root domain, e.g. example.com")
    parser.add_argument("-w", "--wordlist", help="wordlist file for active DNS brute force")
    parser.add_argument("--no-passive", action="store_true", help="skip crt.sh")
    parser.add_argument("--no-active", action="store_true", help="skip DNS brute force")
    parser.add_argument("-t", "--threads", type=int, default=30, help="DNS worker threads (default 30)")
    parser.add_argument("--resolve", action="store_true", help="resolve every hostname found")
    parser.add_argument("--keep-wildcard", action="store_true",
                        help="keep active results even when the domain has a wildcard DNS record")
    parser.add_argument("-o", "--output", help="write results to this file")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of plain text")
    parser.add_argument("--timeout", type=int, default=40, help="crt.sh timeout in seconds (default 40)")
    args = parser.parse_args()

    domain = args.domain.strip().lower().lstrip(".")
    found: dict[str, list[str]] = {}

    if not args.no_passive:
        print(f"[*] passive: querying certificate transparency for {domain}", file=sys.stderr)
        for host in passive_crt(domain, args.timeout):
            found.setdefault(host, [])

    if not args.no_active:
        words = load_wordlist(args.wordlist)
        candidates = [f"{w}.{domain}" for w in words]
        wc = wildcard_ips(domain)
        if wc and not args.keep_wildcard:
            print(f"[!] wildcard DNS: every name resolves to {', '.join(sorted(wc))} "
                  f"- active results would all be false positives, skipping them "
                  f"(use --keep-wildcard to see them anyway)", file=sys.stderr)
        else:
            if wc:
                print(f"[!] wildcard DNS present ({', '.join(sorted(wc))}), keeping results anyway", file=sys.stderr)
            print(f"[*] active: resolving {len(candidates)} candidates", file=sys.stderr)
            with ThreadPoolExecutor(max_workers=args.threads) as pool:
                for host, ips in zip(candidates, pool.map(resolve, candidates)):
                    if ips:
                        found.setdefault(host, ips)

    if args.resolve:
        pending = [h for h, ips in found.items() if not ips]
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            for host, ips in zip(pending, pool.map(resolve, pending)):
                found[host] = ips

    rows = sorted(found.items())
    if args.json:
        out = json.dumps([{"host": h, "ip": ips} for h, ips in rows], indent=2)
    else:
        out = "\n".join(f"{h:<45} {' '.join(ips) if ips else ''}".rstrip() for h, ips in rows)
    print(out)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    print(f"[*] {len(rows)} unique hostnames", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
