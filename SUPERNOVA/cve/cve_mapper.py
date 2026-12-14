"""
Maps a detected service version (from a banner) to known CVEs in the local
cve_database.json.

How it decides:
1. identify_product() pulls a product name and version out of the version text
   with strict patterns (e.g. 'OpenSSH_8.9p1' -> ('openssh', '8.9p1')). If no
   pattern matches, nothing is reported: a guess is worse than no answer.
2. version_key() turns a version into something that sorts correctly,
   including suffixes: 1.3.3 < 1.3.3c, 9.7p1 < 9.8p1, 1.3.3rc1 < 1.3.3.
3. Each database entry is checked against an exact version list or a
   [min, max_exclusive) range.

Every match is labelled as needing verification, because distributions often
patch a CVE without changing the version string the service shows.
"""
import json
import os
import re

_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cve_database.json")

# (product id, regex with one group capturing the version)
_PRODUCT_PATTERNS = [
    ("openssh", re.compile(r"OpenSSH[_-](\d+\.\d+(?:p\d+)?)", re.IGNORECASE)),
    ("vsftpd", re.compile(r"vsFTPd\s+(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("proftpd", re.compile(r"ProFTPD\s+(\d+\.\d+\.\d+(?:[a-z]+\d*)?)", re.IGNORECASE)),
    ("apache_httpd", re.compile(r"\bApache/(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("nginx", re.compile(r"\bnginx/(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("iis", re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.IGNORECASE)),
]

# Suffixes that mean "before the release", so 1.3.3rc1 sorts below 1.3.3
_PRE_RELEASE = {"alpha", "beta", "rc", "pre", "dev"}

_db_cache = None


def load_database(path=_DB_PATH):
    """Loads and caches the CVE list. Returns [] if the file is missing or broken."""
    global _db_cache
    if _db_cache is not None and path == _DB_PATH:
        return _db_cache
    try:
        with open(path, "r", encoding="utf-8") as f:
            entries = json.load(f).get("entries", [])
    except (OSError, ValueError) as e:
        print(f"[!] Could not load CVE database {path}: {e}")
        entries = []
    if path == _DB_PATH:
        _db_cache = entries
    return entries


def identify_product(version_text):
    """Returns (product, version) or (None, None) if the text names no known product."""
    if not version_text:
        return None, None
    for product, pattern in _PRODUCT_PATTERNS:
        match = pattern.search(str(version_text))
        if match:
            return product, match.group(1).lower()
    return None, None


def version_key(version):
    """
    Converts a version string into a tuple that compares correctly.
    Numbers become (0, n), pre-release words (-1, word), other letters (1, word).
    """
    parts = []
    for token in re.findall(r"\d+|[a-z]+", str(version).lower()):
        if token.isdigit():
            parts.append((0, int(token)))
        elif token in _PRE_RELEASE:
            parts.append((-1, token))
        else:
            parts.append((1, token))
    return parts


def compare_versions(a, b):
    """Returns -1, 0 or 1 like a classic cmp(), padding the shorter version."""
    ka, kb = version_key(a), version_key(b)
    length = max(len(ka), len(kb))
    ka += [(0, 0)] * (length - len(ka))
    kb += [(0, 0)] * (length - len(kb))
    return (ka > kb) - (ka < kb)


def _is_affected(version, entry):
    if "versions" in entry:
        return any(compare_versions(version, v) == 0 for v in entry["versions"])
    if "min" in entry and compare_versions(version, entry["min"]) < 0:
        return False
    if "max_exclusive" in entry and compare_versions(version, entry["max_exclusive"]) >= 0:
        return False
    return "min" in entry or "max_exclusive" in entry


def map_cves(version_text, entries=None):
    """
    Returns a list of CVE findings for the version text of one port.
    Each finding has cve, severity, summary, product, detected_version and confidence.
    """
    product, version = identify_product(version_text)
    if not product:
        return []
    if entries is None:
        entries = load_database()

    findings = []
    for entry in entries:
        if entry.get("product") != product:
            continue
        if _is_affected(version, entry):
            findings.append({
                "cve": entry.get("cve"),
                "severity": entry.get("severity", "Unknown"),
                "summary": entry.get("summary", ""),
                "product": product,
                "detected_version": version,
                "confidence": "version match only - verify (backported fixes are common)",
            })
    return findings
