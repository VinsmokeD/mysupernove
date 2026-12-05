# SUPERNOVA: internal network vulnerability scanner

A Python command-line scanner for **authorised lab networks**. It finds live hosts, scans ports, identifies services from their banners and active probes, checks for common misconfigurations, maps service versions to known CVEs, and writes a JSON report.

Built as a team project during the Green Circle for Cybersecurity offensive-security internship (2025–2026), with help from AI coding assistants. This repository is my copy of the team's code with my later fixes. The original lives at [ya7ya-geronimo/SUPERNOVA](https://github.com/ya7ya-geronimo/SUPERNOVA).

## What it does

| Stage | Module | Detail |
|---|---|---|
| Host discovery | `core/discovery.py` | A single IP, a hostname or a CIDR range |
| Port scan | `core/portscan.py` | `top100`, `all`, a list (`22,80,443`) or a range (`1-1000`) |
| Service detection | `core/banner_grabber.py`, `core/service_detection.py` | Banner grabbing plus protocol probes (HTTP, FTP, SMTP, POP3). Each result is marked verified or probable |
| Misconfiguration checks | `checks/` | FTP anonymous login, SMB guest access, Telnet exposed, RDP exposed, cleartext HTTP, missing security headers |
| CVE mapping | `cve/` | Detected product versions matched against a local CVE list |
| Reporting | `reporting/` | A terminal summary and `report.json` |

## Install and run

```bash
cd SUPERNOVA
sudo bash install.sh            # installs pysmb and links `supernova` into /usr/local/bin
supernova -t 192.168.56.10                     # default ports
supernova -t 10.10.10.0/24 -p 22,80,445        # subnet, chosen ports
supernova -t 10.10.10.5 -p top100 --speed 0.5  # faster timeout
supernova -t 10.10.10.5 --ftp --smb            # only the FTP and SMB checks
supernova -t 10.10.10.5 --all -o out.json      # all checks, custom report path
```

## Limits

- Use it only on systems you are authorised to test. It doesn't try to evade detection and it doesn't exploit anything.
- CVE matching depends on the version a banner reveals, so treat a match as something to verify, not a confirmed vulnerability.
- A full-port scan of a /24 is slow unless you lower `--speed`.
