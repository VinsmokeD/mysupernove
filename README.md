# SUPERNOVA: internal network vulnerability scanner

A Python command-line scanner for **authorised lab networks**. It finds live hosts, scans ports, identifies services from their banners and active probes, checks for common misconfigurations, maps service versions to known CVEs, and writes a JSON report.

Built as a team project during the Green Circle for Cybersecurity offensive-security internship (2025–2026), with help from AI coding assistants. This repository is my copy of the team's code with my later fixes. The original lives at [ya7ya-geronimo/SUPERNOVA](https://github.com/ya7ya-geronimo/SUPERNOVA).

## What it does

| Stage | Module | Detail |
|---|---|---|
| Scope check | `main.py` | Accepts an IPv4 address, a hostname or a CIDR range up to a /16. Refuses public (non-private) addresses unless `--allow-public` is given, and always refuses multicast, reserved and `0.0.0.0/8` |
| Host discovery | `core/discovery.py` | Parallel ICMP ping; `--no-ping` treats every host as up for hosts that block ICMP |
| Port scan | `core/portscan.py` | `top100`, `all`, a list (`22,80,443`), a range (`1-1000`) or a mix (`22,8000-8100`); TCP connect scan |
| Service detection | `core/banner_grabber.py`, `core/service_detection.py` | Banner grabbing plus protocol probes (HTTP, FTP, SMTP, POP3, IMAP). Each result is marked verified or probable. Banners are untrusted, so control characters are stripped before printing (`core/sanitize.py`) |
| Misconfiguration checks | `checks/` | FTP anonymous login, SMB anonymous (null session) access, Telnet exposed, RDP exposed, cleartext HTTP, missing security headers. Checks run on their usual ports and on any port where that service was detected |
| CVE mapping | `cve/cve_mapper.py`, `cve/cve_database.json` | Product versions from banners (OpenSSH, vsftpd, ProFTPD, Apache httpd, nginx, IIS) matched against a small local CVE list |
| Reporting | `main.py` | A terminal summary and `report.json` (written with owner-only permissions). `reporting/` holds an older, unconnected report generator |

## Install and run

```bash
cd SUPERNOVA
sudo bash install.sh            # installs pysmb and links `supernova` into /usr/local/bin
supernova -t 192.168.56.10                     # default ports
supernova -t 10.10.10.0/24 -p 22,80,445        # subnet, chosen ports
supernova -t 10.10.10.5 -p top100 --speed 0.5  # faster timeout
supernova -t 10.10.10.5 --ftp --smb            # only the FTP and SMB checks
supernova -t 10.10.10.5 --all -o out.json      # all checks, custom report path
supernova -t 10.10.10.5 --no-ping --telnet     # host blocks ping; Telnet check only
```

Needs Python 3.9 or newer. `pysmb` is optional; without it the SMB check is skipped.

## Tests

```bash
cd SUPERNOVA
python3 -m unittest discover -s tests -v   # offline unit tests, no network
python3 checks/verify_checks.py            # runs the checks against local mock servers
```

## Limits

- Use it only on systems you are authorised to test. It doesn't try to evade detection and it doesn't exploit anything.
- By default it refuses targets outside private ranges (10/8, 172.16/12, 192.168/16, loopback, link-local). `--allow-public` lifts this; use it only with written permission.
- CVE matching depends on the version a banner reveals, so treat a match as something to verify, not a confirmed vulnerability. Linux distributions often backport fixes without changing the version string, and the CVE list is small.
- It uses a TCP connect scan and ping, so it is noisy and IPv4 only.
- A full-port scan of a /24 is slow unless you lower `--speed`.
