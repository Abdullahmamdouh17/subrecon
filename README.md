# subrecon

Subdomain enumeration for authorised reconnaissance: certificate transparency plus DNS brute force, Python standard library only.

## What it does

- **Passive**: pulls every hostname the certificate transparency logs know about for a domain. Tries crt.sh first, falls back to the Cert Spotter API when crt.sh is down (it is down often), and retries each with backoff.
- **Active**: resolves a wordlist of common names against the domain's DNS, in parallel.
- **Wildcard guard**: before brute forcing, it resolves a random label. If that resolves too, the domain has wildcard DNS and every brute-force hit would be a false positive, so it skips them and says so instead of handing you 48 fake subdomains.
- **Resolve mode**: turns every name it found into its IPv4 addresses.

## Requirements

Python 3.8 or newer. Nothing to install: no third-party packages.

```bash
git clone https://github.com/Abdullahmamdouh17/subrecon.git
cd subrecon
python3 subrecon.py --help
```

## Usage

```bash
# passive + active on a domain you own
python3 subrecon.py -d example.com

# passive only, with IPs, saved to a file
python3 subrecon.py -d example.com --no-active --resolve -o hosts.txt

# your own wordlist, 50 threads, JSON out
python3 subrecon.py -d example.com --no-passive -w names.txt -t 50 --json
```

| Flag | Meaning |
| --- | --- |
| `-d, --domain` | root domain to enumerate (required) |
| `-w, --wordlist` | wordlist file for the DNS phase (default: built-in 48-name list) |
| `--no-passive` | skip certificate transparency |
| `--no-active` | skip DNS brute force |
| `--keep-wildcard` | keep brute-force hits even when wildcard DNS is detected |
| `-t, --threads` | DNS worker threads (default 30) |
| `--resolve` | resolve every hostname found |
| `-o, --output` | write results to a file |
| `--json` | emit JSON |

## Example run

Real output, nmap.org, 25 December 2026:

```console
$ python3 subrecon.py -d nmap.org
[*] passive: querying certificate transparency for nmap.org
[!] attempt 1/3 failed: HTTP Error 502: Bad Gateway
[!] attempt 2/3 failed: HTTP Error 502: Bad Gateway
[!] attempt 3/3 failed: HTTP Error 502: Bad Gateway
[!] wildcard DNS: every name resolves to 50.116.1.184 - active results would all be false positives, skipping them (use --keep-wildcard to see them anyway)
[*] 3 unique hostnames
issues.nmap.org
svn.nmap.org
www.nmap.org
```

crt.sh was returning 502 that day, so the names above came from the Cert Spotter fallback. The wildcard warning is the tool doing its job: `nmap.org` answers for any name you invent, so the 48 brute-force hits were all fake and were dropped.

## How it works

`subrecon.py` builds the crt.sh query, parses `name_value` from each certificate record, strips wildcards and deduplicates, then maps the wordlist over `socket.getaddrinfo` with a thread pool. Wildcard detection is one extra DNS lookup for a random label before the brute force starts.

## Legal

Only run this against domains you own or have written permission to test. Enumerating someone else's infrastructure can be illegal where you live and will get you banned from most networks.

## Licence

MIT, see [LICENSE](LICENSE).
