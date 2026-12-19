#!/usr/bin/env python3
"""
Offline unit tests for NetSpecter core logic:
  - Alert classification & word-boundary matching
  - Benign noise filtering
  - Sliding-window threshold enforcement
  - IPv4/IPv6 validation & firewall binary selection
  - PBKDF2-HMAC-SHA256 & legacy password verification

Run from repository root:
    PYTHONPATH=src python3 -m unittest discover -s tests -p "test_classifier.py" -v
"""

import hashlib
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netspecter.core.blocker import ipt_bin, valid_ip
from netspecter.core.monitor import SIGNATURES, AlertMonitor, classify, is_noisy


class _DummyBlocker:
    def __init__(self):
        self.blocked = []
        self.alerts = []

    def increment_alert(self, attack_type: str):
        self.alerts.append(attack_type)

    def block_ip(self, ip: str, reason: str, duration=None, permanent=False):
        self.blocked.append((ip, reason, duration, permanent))
        return True


class TestAlertClassifier(unittest.TestCase):
    def test_known_attack_signatures(self):
        self.assertEqual(
            classify("ET SCAN Nmap Scripting Engine User-Agent Detected", "Detection of a Network Scan", 80),
            "nmap_scan",
        )
        self.assertEqual(
            classify("ET SCAN Potential SSH Scan", "Attempted Information Leak", 22),
            "brute_force_ssh",
        )
        self.assertEqual(
            classify("SSH Brute Force", "", 22),
            "brute_force_ssh",
        )
        self.assertEqual(
            classify("ET SCAN Nikto Web App Scan in Progress", "Web Application Attack", 80),
            "web_attack",
        )
        self.assertEqual(
            classify("ET EXPLOIT SQL Injection Attempt", "Exploit", 443),
            "exploit",
        )
        self.assertEqual(
            classify("Remote Code Execution (RCE) attempt", "Attempted Administrator Privilege Gain", 80),
            "exploit",
        )
        self.assertEqual(
            classify("ET MALWARE Generic Trojan C2 Beacon", "A Network Trojan was detected", 443),
            "malware",
        )
        self.assertEqual(
            classify("ET DOS Possible TCP SYN Flood", "Denial of Service", 80),
            "dos_attack",
        )

    def test_short_acronym_word_boundary(self):
        # "Force" contains "rce" as substring; must NOT misclassify as exploit (RCE).
        self.assertEqual(classify("FTP Brute Force Login", "", 21), "brute_force_ftp")

    def test_port_fallback(self):
        self.assertEqual(classify("Unrecognized signature", "Misc", 22), "brute_force_ssh")
        self.assertEqual(classify("Unrecognized signature", "Misc", 21), "brute_force_ftp")
        self.assertEqual(classify("Unrecognized signature", "Misc", 443), "web_attack")
        self.assertEqual(classify("Unrecognized signature", "Misc", 9999), "unknown")

    def test_noise_filter(self):
        self.assertTrue(is_noisy("ET POLICY Spotify Client Traffic"))
        self.assertTrue(is_noisy("ET INFO Kali Linux hostname in DHCP"))
        self.assertFalse(is_noisy("ET SCAN Nmap SYN Scan"))


class TestThresholds(unittest.TestCase):
    def test_sliding_window_blocks_only_at_threshold(self):
        monitor = AlertMonitor(_DummyBlocker())
        ssh_def = SIGNATURES["brute_force_ssh"]  # threshold: 3 alerts / 60s
        self.assertFalse(monitor._threshold_ok("198.51.100.10", "brute_force_ssh", ssh_def))
        self.assertFalse(monitor._threshold_ok("198.51.100.10", "brute_force_ssh", ssh_def))
        self.assertTrue(monitor._threshold_ok("198.51.100.10", "brute_force_ssh", ssh_def))


class TestIPHelpers(unittest.TestCase):
    def test_valid_ip_and_binary_selection(self):
        self.assertTrue(valid_ip("192.168.1.1"))
        self.assertTrue(valid_ip("2001:db8::1"))
        self.assertFalse(valid_ip("not-an-ip"))
        self.assertEqual(ipt_bin("192.168.1.1"), "iptables")
        self.assertEqual(ipt_bin("2001:db8::1"), "ip6tables")


class TestPasswordHashing(unittest.TestCase):
    def test_pbkdf2_and_legacy_verification(self):
        # Allow testing hashing helpers even when mysqlclient isn't installed locally
        if "MySQLdb" not in sys.modules:
            cursors_mod = types.SimpleNamespace(DictCursor=object)
            sys.modules["MySQLdb"] = types.SimpleNamespace(cursors=cursors_mod, IntegrityError=Exception)
            sys.modules["MySQLdb.cursors"] = cursors_mod

        from netspecter.storage.database import _check_password, _hash_password

        salt = "0123456789abcdef"
        hashed = _hash_password("S3cur3P@ss!", salt)
        self.assertTrue(hashed.startswith("pbkdf2_sha256$"))
        self.assertTrue(_check_password("S3cur3P@ss!", salt, hashed))
        self.assertFalse(_check_password("wrong", salt, hashed))

        legacy = hashlib.sha256((salt + "legacyPass").encode()).hexdigest()
        self.assertTrue(_check_password("legacyPass", salt, legacy))
        self.assertFalse(_check_password("wrong", salt, legacy))


class TestTelegramAndCliHelpers(unittest.TestCase):
    def test_telegram_html_escaping(self):
        if "requests" not in sys.modules:
            sys.modules["requests"] = types.SimpleNamespace(post=None)
        from netspecter.notifications.telegram_bot import build_alert_msg, build_ddos_msg

        msg = build_alert_msg("203.0.113.5", "web_attack", 1, 80, "ET WEB <script>alert(1)&x</script>")
        self.assertIn("&lt;script&gt;alert(1)&amp;x&lt;/script&gt;", msg)
        self.assertNotIn("<script>", msg)

        dmsg = build_ddos_msg("dos_attack", 12, ["203.0.113.1", "<bad>"], 60)
        self.assertIn("&lt;bad&gt;", dmsg)

    def test_engine_import_without_root(self):
        # Importing engine must not require root write permissions to /var/log/netspecter
        import netspecter.core.engine as engine
        self.assertTrue(hasattr(engine, "IDSIPSSystem"))

    def test_launcher_skip_traceback_line(self):
        from netspecter.cli.launcher import format_log_line
        self.assertIsNone(format_log_line('python3[123]:   File "/opt/netspecter/x.py", line 42, in foo'))
        self.assertIsNone(format_log_line('python3[123]: error at line 99'))


class TestI18nLocaleDetection(unittest.TestCase):
    def setUp(self):
        import os
        self._env_backup = {k: os.environ.get(k) for k in ("NETSPECTER_LANG", "LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE")}

    def tearDown(self):
        import os
        from netspecter.i18n import set_lang
        set_lang(None)
        for k, v in self._env_backup.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_turkish_locale_selects_tr_and_others_select_en(self):
        import os
        from netspecter.i18n import detect_system_lang, set_lang

        set_lang(None)
        for k in ("NETSPECTER_LANG", "LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
            os.environ.pop(k, None)

        os.environ["LC_ALL"] = "tr_TR.UTF-8"
        self.assertEqual(detect_system_lang(), "tr")

        for non_tr in ("en_US.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8", "ja_JP.UTF-8"):
            os.environ["LC_ALL"] = non_tr
            self.assertEqual(detect_system_lang(), "en", f"Failed for {non_tr}")

    def test_manual_switch_and_env_override(self):
        import os
        from netspecter.i18n import attack_label, get_lang, set_lang, t

        os.environ["LC_ALL"] = "de_DE.UTF-8"
        os.environ["NETSPECTER_LANG"] = "tr"
        set_lang(None)
        self.assertEqual(get_lang(), "tr")
        self.assertEqual(attack_label("nmap_scan"), "Port Tarama")

        set_lang("en")
        self.assertEqual(get_lang(), "en")
        self.assertEqual(attack_label("nmap_scan"), "Port Scan")
        self.assertIn("ACTIVE", t("cli_active"))

        set_lang("tr")
        self.assertEqual(get_lang(), "tr")
        self.assertIn("AKTİF", t("cli_active"))

    def test_telegram_localized_en_and_tr(self):
        if "requests" not in sys.modules:
            sys.modules["requests"] = types.SimpleNamespace(post=None)
        from netspecter.notifications.telegram_bot import build_alert_msg

        msg_en = build_alert_msg("203.0.113.5", "nmap_scan", 2, 80, "ET SCAN Nmap", lang="en")
        self.assertIn("NetSpecter Alert", msg_en)
        self.assertIn("Port Scan", msg_en)

        msg_tr = build_alert_msg("203.0.113.5", "nmap_scan", 2, 80, "ET SCAN Nmap", lang="tr")
        self.assertIn("NetSpecter Uyarısı", msg_tr)
        self.assertIn("Port Tarama", msg_tr)


if __name__ == "__main__":
    unittest.main()
