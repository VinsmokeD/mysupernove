"""
Offline unit tests for the review fixes (scope rules, port parsing, banner
cleaning, service detection, CVE matching, check helpers, report writing).
They use only the standard library and never touch the network.

Run from the SUPERNOVA folder:  python3 -m unittest discover -s tests -v
"""
import json
import os
import stat
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import main  # noqa: E402
from core.sanitize import clean_text  # noqa: E402
from core.discovery import build_ping_command  # noqa: E402
from core.service_detection import detect_service_and_version  # noqa: E402
from cve.cve_mapper import compare_versions, identify_product, map_cves  # noqa: E402
from checks.network_checks import read_ftp_reply  # noqa: E402
from checks.web_checks import read_http_head  # noqa: E402


class FakeSocket:
    """Returns pre-set chunks from recv(), like a TCP stream split into packets."""

    def __init__(self, chunks):
        self.chunks = list(chunks)

    def recv(self, _size):
        return self.chunks.pop(0) if self.chunks else b""


class TargetScopeTests(unittest.TestCase):
    def test_private_single_ip_allowed(self):
        self.assertEqual(main.get_ips_from_target("192.168.56.10"), ["192.168.56.10"])

    def test_private_cidr_allowed(self):
        self.assertEqual(len(main.get_ips_from_target("10.10.10.0/24")), 254)

    def test_slash_32_returns_the_address(self):
        self.assertEqual(main.get_ips_from_target("10.0.0.5/32"), ["10.0.0.5"])

    def test_public_refused_by_default(self):
        with self.assertRaises(main.TargetError):
            main.get_ips_from_target("8.8.8.8")

    def test_range_straddling_private_and_public_refused(self):
        with self.assertRaises(main.TargetError):
            main.get_ips_from_target("10.0.0.0/7")

    def test_public_allowed_with_flag(self):
        self.assertEqual(main.get_ips_from_target("8.8.8.8", allow_public=True), ["8.8.8.8"])

    def test_ipv6_refused(self):
        with self.assertRaises(main.TargetError):
            main.get_ips_from_target("fd00::1")

    def test_multicast_and_unspecified_refused(self):
        for target in ("224.0.0.1", "0.0.0.0", "0.0.0.0/8"):
            with self.assertRaises(main.TargetError, msg=target):
                main.get_ips_from_target(target, allow_public=True)

    def test_too_large_refused(self):
        with self.assertRaises(main.TargetError):
            main.get_ips_from_target("10.0.0.0/8")

    def test_hostname_with_shell_characters_refused_without_lookup(self):
        for target in ("lab;id", "$(id)", "-oProxyCommand=x", "a b"):
            with self.assertRaises(main.TargetError, msg=target):
                main.get_ips_from_target(target)


class PortParsingTests(unittest.TestCase):
    def test_default_and_named_lists(self):
        self.assertIn(445, main.parse_ports(None))
        self.assertEqual(len(main.parse_ports("top100")), 100)
        self.assertEqual(len(main.parse_ports("all")), 65535)

    def test_mixed_list_is_sorted_and_unique(self):
        self.assertEqual(main.parse_ports("80,22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_invalid_ports_exit(self):
        for value in ("0", "65536", "100-1", "1-", "abc", "22,,80"):
            with self.assertRaises(SystemExit, msg=value):
                main.parse_ports(value)

    def test_timeout_and_threads_validation(self):
        import argparse
        for bad in ("0", "-1", "61", "nan-ish"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                main.positive_timeout(bad)
        self.assertEqual(main.positive_timeout("0.5"), 0.5)
        with self.assertRaises(argparse.ArgumentTypeError):
            main.thread_count("0")


class SanitizeAndDetectionTests(unittest.TestCase):
    def test_escape_sequences_removed(self):
        cleaned = clean_text("Apache\x1b]0;owned\x07\x1b[2J\r\nX-Evil: 1")
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertNotIn("\n", cleaned)

    def test_length_limited(self):
        self.assertLessEqual(len(clean_text("A" * 5000)), 203)

    def test_ssh_must_start_banner(self):
        service, _ = detect_service_and_version("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nssh-rsa AAAA", 80)
        self.assertTrue(service.startswith("HTTP"))
        service, version = detect_service_and_version("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n", 22)
        self.assertEqual(service, "SSH (Verified)")
        self.assertIn("OpenSSH_8.9p1", version)

    def test_multiline_ftp_banner(self):
        service, version = detect_service_and_version("220-FileZilla Server 0.9.60 beta\r\n220 ready\r\n", 21)
        self.assertEqual(service, "FTP (Verified)")
        self.assertTrue(version.startswith("FileZilla Server 0.9.60"))

    def test_hostile_banner_is_cleaned(self):
        _, version = detect_service_and_version("HTTP/1.1 200 OK\r\nServer: nginx\x1b[31m/1.4.0\r\n\r\n", 80)
        self.assertNotIn("\x1b", version)


class CveMapperTests(unittest.TestCase):
    def test_version_ordering(self):
        self.assertLess(compare_versions("1.3.3", "1.3.3c"), 0)
        self.assertLess(compare_versions("1.3.3rc1", "1.3.3"), 0)
        self.assertLess(compare_versions("9.7p1", "9.8p1"), 0)
        self.assertEqual(compare_versions("2.4.49", "2.4.49"), 0)
        self.assertGreater(compare_versions("8.10p1", "8.9p1"), 0)

    def test_identify_product(self):
        self.assertEqual(identify_product("(vsFTPd 2.3.4)"), ("vsftpd", "2.3.4"))
        self.assertEqual(identify_product("OpenSSH_9.6p1 Ubuntu-3ubuntu13"), ("openssh", "9.6p1"))
        self.assertEqual(identify_product("Apache-Coyote/1.1"), (None, None))
        self.assertEqual(identify_product("Apache"), (None, None))

    def test_known_matches(self):
        ids = lambda text: {f["cve"] for f in map_cves(text)}
        self.assertIn("CVE-2011-2523", ids("(vsFTPd 2.3.4)"))
        self.assertEqual(ids("(vsFTPd 3.0.3)"), set())
        self.assertEqual(ids("Apache/2.4.49 (Unix)"), {"CVE-2021-41773", "CVE-2021-42013"})
        self.assertEqual(ids("Apache/2.4.50 (Unix)"), {"CVE-2021-42013"})
        self.assertEqual(ids("Apache/2.4.51 (Unix)"), set())
        self.assertIn("CVE-2024-6387", ids("OpenSSH_9.6p1 Ubuntu"))
        self.assertNotIn("CVE-2024-6387", ids("OpenSSH_9.8p1"))
        self.assertNotIn("CVE-2024-6387", ids("OpenSSH_8.4p1"))
        self.assertIn("CVE-2018-15473", ids("OpenSSH_7.4"))
        self.assertIn("CVE-2010-4221", ids("ProFTPD 1.3.3b Server"))
        self.assertNotIn("CVE-2010-4221", ids("ProFTPD 1.3.3c Server"))

    def test_every_match_says_verify(self):
        for finding in map_cves("Apache/2.4.49"):
            self.assertIn("verify", finding["confidence"])


class CheckHelperTests(unittest.TestCase):
    def test_ftp_multiline_reply(self):
        sock = FakeSocket([b"220-Welcome\r\n220-to the", b" lab\r\n220 Ready\r\n"])
        code, text = read_ftp_reply(sock)
        self.assertEqual(code, "220")
        self.assertIn("Ready", text)

    def test_http_head_split_across_packets(self):
        sock = FakeSocket([b"HTTP/1.1 200 OK\r\nServer: a\r\n", b"X-Frame-Options: DENY\r\n\r\nbody"])
        head = read_http_head(sock)
        self.assertIn("X-Frame-Options", head)
        self.assertNotIn("body", head)

    def test_select_ports_uses_service_names(self):
        ports = [
            {"port": 21, "service": "FTP (Verified)"},
            {"port": 2121, "service": "FTP (Verified)"},
            {"port": 8443, "service": "HTTPS (Verified)"},
            {"port": 9000, "service": "HTTP (Verified)"},
        ]
        self.assertEqual(main.select_ports(ports, {21}, ("FTP",)), [21, 2121])
        self.assertEqual(main.select_ports(ports, {80}, ("HTTP", "HTTP-Proxy")), [9000])

    def test_ping_commands_use_integer_timeouts(self):
        self.assertEqual(build_ping_command("10.0.0.1", 1.0, "windows")[4], "1000")
        self.assertEqual(build_ping_command("10.0.0.1", 0.5, "linux")[-2], "1")
        self.assertEqual(build_ping_command("10.0.0.1", 0.5, "darwin")[-2], "500")


class ReportWritingTests(unittest.TestCase):
    def test_report_is_private_and_replaces_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = os.path.join(tmp, "victim.txt")
            with open(victim, "w") as f:
                f.write("keep me")
            link = os.path.join(tmp, "report.json")
            os.symlink(victim, link)

            main.write_report(link, {"hosts": {}})

            with open(victim) as f:
                self.assertEqual(f.read(), "keep me")
            self.assertFalse(os.path.islink(link))
            with open(link) as f:
                self.assertEqual(json.load(f), {"hosts": {}})
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(link).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
