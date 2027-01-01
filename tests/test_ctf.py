"""
CTF Yardımcı & Öğretim Aracı için standart kütüphane tabanlı birim ve statik testler.
"""

from __future__ import annotations

import ast
import base64
import binascii
import contextlib
from email.message import Message
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error
import zipfile
import zlib

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import CTF  # noqa: E402
from Tools import (  # noqa: E402
    codec,
    common,
    dig,
    exiftool,
    forensics,
    openvpn,
    ping_traceroute,
    reference,
    session_mgr,
    subnet_calc,
    web_inspect,
    whois,
)


class TestCTFMain(unittest.TestCase):
    """CTF.py import, banner, modül tablosu, CLI argümanları ve menü akışı testleri."""

    def setUp(self) -> None:
        self._prev_dry_run = common.is_dry_run()
        self._prev_preview = common.is_preview_mode()
        self._prev_save_output = common.is_save_output()
        self._prev_custom_wl_dir = common.get_custom_wordlist_dir()
        self._prev_session = common.get_active_session()
        self._cfg_tmpdir = tempfile.TemporaryDirectory()
        self._isolated_cfg_path = Path(self._cfg_tmpdir.name) / "config.json"
        self._cfg_patch_common = mock.patch.object(common, "CONFIG_PATH", self._isolated_cfg_path)
        self._cfg_patch_ctf = mock.patch.object(CTF, "CONFIG_PATH", self._isolated_cfg_path)
        self._cfg_patch_common.start()
        self._cfg_patch_ctf.start()
        common.set_dry_run(False)
        common.set_preview_mode(False)
        common.set_save_output(False)
        common.set_custom_wordlist_dir(None)
        common.set_active_session(None)

    def tearDown(self) -> None:
        self._cfg_patch_ctf.stop()
        self._cfg_patch_common.stop()
        self._cfg_tmpdir.cleanup()
        common.set_dry_run(self._prev_dry_run)
        common.set_preview_mode(self._prev_preview)
        common.set_save_output(self._prev_save_output)
        common.set_custom_wordlist_dir(self._prev_custom_wl_dir)
        if self._prev_session is None:
            common.set_active_session(None)
        else:
            common.set_active_session(self._prev_session[0], self._prev_session[1])

    def test_banner_and_tool_modules_count(self) -> None:
        self.assertIn(common.PURPLE, CTF.BANNER)
        self.assertIn("/  |/  / ____/ /", CTF.BANNER)
        self.assertIn("CTF Yardımcı & Öğretim Aracı", CTF.BANNER)
        self.assertEqual(len(CTF.TOOL_MODULES), 23)
        for new_id in ("7", "8", "23", "24", "50", "51"):
            self.assertIn(new_id, CTF.TOOL_MODULES)
        self.assertIs(CTF.TOOL_MODULES["8"], web_inspect)

    def test_all_23_modules_importable_and_callable_run(self) -> None:
        self.assertEqual(len(CTF.TOOL_MODULES), 23)
        for tool_id, mod in CTF.TOOL_MODULES.items():
            with self.subTest(tool_id=tool_id, module=getattr(mod, "__name__", str(mod))):
                self.assertTrue(hasattr(mod, "run"), f"{mod} içinde run() bulunamadı")
                self.assertTrue(callable(mod.run), f"{mod}.run çağrılabilir değil")

    def test_menu_99_tool_status_flow_then_quit(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(CTF, "enable_ansi"),
            mock.patch.object(CTF, "clear_output_area"),
            mock.patch.object(CTF, "print_tool_status", wraps=CTF.print_tool_status) as spy_status,
            mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
            mock.patch("builtins.input", side_effect=["99", "", "q"]),
            contextlib.redirect_stdout(buf),
        ):
            CTF.main([])

        output = buf.getvalue()
        spy_status.assert_called_once()
        self.assertIn("Araç Kurulum Kontrolü", output)
        self.assertIn("Çıkış yapılıyor", output)

    def test_parse_args_defaults_and_flags(self) -> None:
        default_args = CTF.parse_args([])
        self.assertFalse(default_args.check)
        self.assertIsNone(default_args.history)
        self.assertFalse(default_args.dry_run)
        self.assertFalse(default_args.preview)
        self.assertFalse(default_args.save_output)
        self.assertIsNone(default_args.session)

        args = CTF.parse_args(
            ["--check", "--history", "--dry-run", "--preview", "--save-output", "--session", "htb-box"]
        )
        self.assertTrue(args.check)
        self.assertEqual(args.history, 20)
        self.assertTrue(args.dry_run)
        self.assertTrue(args.preview)
        self.assertTrue(args.save_output)
        self.assertEqual(args.session, "htb-box")

        hist_args = CTF.parse_args(["--history", "5"])
        self.assertEqual(hist_args.history, 5)

    def test_main_cli_check_and_history(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(CTF, "enable_ansi"),
            mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
            contextlib.redirect_stdout(buf),
        ):
            CTF.main(["--check"])
        self.assertIn("Araç Kurulum Kontrolü", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "history.log"
            # Boş / yokken mesaj
            buf = io.StringIO()
            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                contextlib.redirect_stdout(buf),
            ):
                CTF.main(["--history", "5"])
            self.assertIn("Henüz komut geçmişi yok", buf.getvalue())

            # Satırlar varken son N satır
            log_path.write_text("line1\nline2\nline3\n", encoding="utf-8")
            buf = io.StringIO()
            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                contextlib.redirect_stdout(buf),
            ):
                CTF.main(["--history", "2"])
            out = buf.getvalue()
            self.assertNotIn("line1", out)
            self.assertIn("line2", out)
            self.assertIn("line3", out)

            # --history 0 ve negatif değerler için uyarı verilmeli
            for argv_bad in (["--history", "0"], ["--history=-5"]):
                buf = io.StringIO()
                with (
                    mock.patch.object(CTF, "enable_ansi"),
                    mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                    contextlib.redirect_stdout(buf),
                ):
                    CTF.main(argv_bad)
                warn_out = buf.getvalue()
                self.assertIn("0'dan büyük", warn_out)
                self.assertNotIn("line3", warn_out)

    def test_main_cli_dry_run_preview_and_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(CTF, "clear_output_area"),
                mock.patch.object(common, "SESSIONS_DIR", Path(tmpdir)),
                mock.patch("builtins.input", side_effect=["q"]),
                contextlib.redirect_stdout(buf),
            ):
                CTF.main(["--dry-run", "--preview", "--save-output", "--session", "lab-01"])

            self.assertTrue(common.is_dry_run())
            self.assertTrue(common.is_preview_mode())
            self.assertTrue(common.is_save_output())
            active = common.get_active_session()
            self.assertIsNotNone(active)
            assert active is not None
            self.assertEqual(active[0], "lab-01")
            self.assertTrue((Path(tmpdir) / "lab-01" / "notes.md").exists())
            out = buf.getvalue()
            self.assertIn("Oturum: lab-01", out)
            self.assertIn("DRY-RUN: AÇIK", out)
            self.assertIn("ÖNİZLEME: AÇIK", out)
            self.assertIn("KAYIT: AÇIK", out)

    def test_print_main_menu_max_line_width_78(self) -> None:
        ansi_re = re.compile(r"\x1b\[[0-9;]*m")
        buf = io.StringIO()
        with (
            mock.patch.object(CTF, "clear_output_area"),
            contextlib.redirect_stdout(buf),
        ):
            CTF.print_main_menu()

        plain_lines = [ansi_re.sub("", line) for line in buf.getvalue().splitlines()]
        self.assertTrue(plain_lines)
        self.assertTrue(any("8-WEB/TLS" in line for line in plain_lines))
        max_len = max(len(line) for line in plain_lines)
        self.assertLessEqual(
            max_len,
            78,
            f"print_main_menu() satırı 78 karakteri aştı (max={max_len})",
        )

    def test_menu_97_mode_toggle_flow(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(CTF, "enable_ansi"),
            mock.patch.object(CTF, "clear_output_area"),
            mock.patch("builtins.input", side_effect=["97", "1", "2", "3", "0", "q"]),
            contextlib.redirect_stdout(buf),
        ):
            CTF.main([])

        self.assertTrue(common.is_dry_run())
        self.assertTrue(common.is_preview_mode())
        self.assertTrue(common.is_save_output())
        out = buf.getvalue()
        self.assertIn("Önizleme / Dry-Run / Kayıt Modu", out)
        self.assertIn("DRY-RUN: AÇIK", out)
        self.assertIn("ÖNİZLEME: AÇIK", out)
        self.assertIn("KAYIT: AÇIK", out)

        # Tekrar kapatma doğrulaması
        with (
            mock.patch.object(CTF, "enable_ansi"),
            mock.patch.object(CTF, "clear_output_area"),
            mock.patch("builtins.input", side_effect=["97", "1", "2", "3", "q", "q"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            CTF.main([])

        self.assertFalse(common.is_dry_run())
        self.assertFalse(common.is_preview_mode())
        self.assertFalse(common.is_save_output())

    def test_menu_97_save_config_and_custom_wordlist_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_dir = Path(tmpdir) / "custom_wordlists"
            custom_dir.mkdir()

            buf = io.StringIO()
            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(CTF, "clear_output_area"),
                mock.patch(
                    "builtins.input",
                    side_effect=["97", "1", "5", str(custom_dir), "", "4", "", "0", "q"],
                ),
                contextlib.redirect_stdout(buf),
            ):
                CTF.main([])

            out = buf.getvalue()
            self.assertIn("Özel wordlist klasörü ayarlandı", out)
            self.assertIn("Ayarlar kaydedildi", out)
            self.assertEqual(common.get_custom_wordlist_dir(), custom_dir)
            self.assertTrue(self._isolated_cfg_path.is_file())
            saved = json.loads(self._isolated_cfg_path.read_text(encoding="utf-8"))
            self.assertTrue(saved["dry_run"])
            self.assertFalse(saved["preview_mode"])
            self.assertFalse(saved["save_output"])
            self.assertEqual(saved["custom_wordlist_dir"], str(custom_dir))

            # Boş Enter ile özel wordlist klasörü temizleme
            buf_clear = io.StringIO()
            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(CTF, "clear_output_area"),
                mock.patch("builtins.input", side_effect=["97", "5", "", "", "0", "q"]),
                contextlib.redirect_stdout(buf_clear),
            ):
                CTF.main([])

            self.assertIn("Özel wordlist klasörü temizlendi", buf_clear.getvalue())
            self.assertIsNone(common.get_custom_wordlist_dir())

    def test_cli_flags_override_saved_user_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            custom_dir = Path(tmpdir) / "saved_wl"
            self._isolated_cfg_path.write_text(
                json.dumps(
                    {
                        "dry_run": False,
                        "preview_mode": False,
                        "save_output": False,
                        "custom_wordlist_dir": str(custom_dir),
                    }
                ),
                encoding="utf-8",
            )

            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(CTF, "clear_output_area"),
                mock.patch("builtins.input", side_effect=["q"]),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                CTF.main(["--dry-run", "--preview", "--save-output"])

            self.assertTrue(common.is_dry_run())
            self.assertTrue(common.is_preview_mode())
            self.assertTrue(common.is_save_output())
            self.assertEqual(common.get_custom_wordlist_dir(), custom_dir)

            # Kayıtlı True ayarlar korunurken yalnızca yeni CLI bayrağı eklenir
            common.set_dry_run(False)
            common.set_preview_mode(False)
            common.set_save_output(False)
            self._isolated_cfg_path.write_text(
                json.dumps(
                    {
                        "dry_run": True,
                        "preview_mode": True,
                        "save_output": False,
                        "custom_wordlist_dir": None,
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(CTF, "enable_ansi"),
                mock.patch.object(CTF, "clear_output_area"),
                mock.patch("builtins.input", side_effect=["q"]),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                CTF.main(["--save-output"])

            self.assertTrue(common.is_dry_run())
            self.assertTrue(common.is_preview_mode())
            self.assertTrue(common.is_save_output())
            self.assertIsNone(common.get_custom_wordlist_dir())

    def test_ctf_py_shebang_and_lf_line_endings(self) -> None:
        raw = (BASE_DIR / "CTF.py").read_bytes()
        self.assertTrue(
            raw.startswith(b"#!/usr/bin/env python3\n"),
            "CTF.py 1. satırda '#!/usr/bin/env python3' shebang ve LF içermeli",
        )
        self.assertNotIn(b"\r\n", raw, "CTF.py içinde CRLF (\\r\\n) bulunmamalı")


class TestCommonHelpers(unittest.TestCase):
    """Tools/common.py yardımcı fonksiyon testleri."""

    def setUp(self) -> None:
        self._prev_target_host = common.get_last_target("host")
        self._prev_target_ip = common.get_last_target("ip")
        self._prev_dry_run = common.is_dry_run()
        self._prev_preview = common.is_preview_mode()
        self._prev_save_output = common.is_save_output()
        self._prev_custom_wl_dir = common.get_custom_wordlist_dir()
        self._prev_session = common.get_active_session()
        common.set_last_target("", kind="host")
        common.set_last_target("", kind="ip")
        common.set_dry_run(False)
        common.set_preview_mode(False)
        common.set_save_output(False)
        common.set_custom_wordlist_dir(None)
        common.set_active_session(None)

    def tearDown(self) -> None:
        common.set_last_target(self._prev_target_host, kind="host")
        common.set_last_target(self._prev_target_ip, kind="ip")
        common.set_dry_run(self._prev_dry_run)
        common.set_preview_mode(self._prev_preview)
        common.set_save_output(self._prev_save_output)
        common.set_custom_wordlist_dir(self._prev_custom_wl_dir)
        if self._prev_session is None:
            common.set_active_session(None)
        else:
            common.set_active_session(self._prev_session[0], self._prev_session[1])

    def test_check_tool_installed_missing_and_present(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch("Tools.common.shutil.which", return_value=None),
            contextlib.redirect_stdout(buf),
        ):
            self.assertFalse(common.check_tool_installed("olmayan_arac_xyz"))
        self.assertIn("kurulu değil", buf.getvalue())

        with mock.patch("Tools.common.shutil.which", return_value="/usr/bin/nmap"):
            self.assertTrue(common.check_tool_installed("nmap"))

    def test_resolve_wordlist_path_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # 1) Eksik dosya
            missing = tmp / "missing.txt"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertIsNone(common.resolve_wordlist_path(str(missing)))
            self.assertIn("bulunamadı", buf.getvalue())

            # 2) 0 byte dosya
            empty_file = tmp / "empty.txt"
            empty_file.write_bytes(b"")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertIsNone(common.resolve_wordlist_path(str(empty_file)))
            self.assertIn("0 byte", buf.getvalue())

            # 3) Yalnızca sıkıştırılmış .gz
            only_gz = tmp / "only.txt.gz"
            only_gz.write_bytes(b"fake-gz-data")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertIsNone(common.resolve_wordlist_path(str(only_gz)))
            self.assertIn("gunzip", buf.getvalue())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertIsNone(common.resolve_wordlist_path(str(tmp / "only.txt")))
            self.assertIn("gunzip", buf.getvalue())

            # 4) Açılmış .txt + .gz birlikte mevcutsa .gz verilince .txt döner
            unpacked = tmp / "both.txt"
            unpacked.write_text("admin\nroot\n", encoding="utf-8")
            packed = tmp / "both.txt.gz"
            packed.write_bytes(b"fake-gz-data")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                result = common.resolve_wordlist_path(str(packed))
            self.assertEqual(result, str(unpacked))

            # 5) Çevre tırnak temizleme
            self.assertEqual(common.resolve_wordlist_path(f'"{unpacked}"'), str(unpacked))
            self.assertEqual(common.resolve_wordlist_path(f"'{unpacked}'"), str(unpacked))

    def test_ask_port_valid_invalid_and_allow_empty(self) -> None:
        for valid in ("1", "443", "65535"):
            with mock.patch("builtins.input", return_value=valid):
                self.assertEqual(common.ask_port("Port: "), valid)

        buf = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=["0", "65536", "abc", "443"]),
            contextlib.redirect_stdout(buf),
        ):
            self.assertEqual(common.ask_port("Port: "), "443")
        self.assertEqual(buf.getvalue().count("Geçersiz port numarası"), 3)

        with mock.patch("builtins.input", return_value=""):
            self.assertEqual(common.ask_port("Port: ", allow_empty=True), "")

        with mock.patch("builtins.input", return_value="00443"):
            self.assertEqual(common.ask_port("Port: "), "443")

    def test_ask_target_session_memory(self) -> None:
        with mock.patch("builtins.input", side_effect=["10.10.10.10", "", "example.com", "192.168.1.5", "", ""]):
            first = common.ask_target("Hedef: ")
            second = common.ask_target("Hedef: ")
            third = common.ask_target("Hedef: ")
            ip_first = common.ask_target("IP: ", kind="ip")
            ip_second = common.ask_target("IP: ", kind="ip")
            host_again = common.ask_target("Hedef: ")

        self.assertEqual(first, "10.10.10.10")
        self.assertEqual(second, "10.10.10.10")
        self.assertEqual(third, "example.com")
        self.assertEqual(ip_first, "192.168.1.5")
        self.assertEqual(ip_second, "192.168.1.5")
        self.assertEqual(host_again, "example.com")
        self.assertEqual(common.get_last_target("host"), "example.com")
        self.assertEqual(common.get_last_target("ip"), "192.168.1.5")

    def test_required_tools_platform_trace_binary(self) -> None:
        tool_names = [name for name, _ in common.REQUIRED_TOOLS]
        expected = "tracert" if os.name == "nt" else "traceroute"
        self.assertIn(expected, tool_names)

    def test_pause_and_clear_does_not_double_clear(self) -> None:
        with (
            mock.patch("builtins.input", return_value=""),
            mock.patch.object(common, "clear_output_area") as mock_clear,
        ):
            common._pause_and_clear()
        mock_clear.assert_not_called()

    def test_run_command_stdout_missing_parent_dir_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_out = Path(tmpdir) / "olmayan_klasor" / "out.bin"
            buf = io.StringIO()
            with (
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
                mock.patch("Tools.common.subprocess.run") as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command(["tool", "-v"], stdout_path=str(bad_out))

            output = buf.getvalue()
            mock_run.assert_not_called()
            self.assertIn("Çıktı dosyası açılamadı veya yazılamadı", output)
            self.assertNotIn("PATH içinde", output)

    def test_run_command_masks_sensitive_passwords_in_history_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "history.log"
            completed = subprocess.CompletedProcess(args=["ok"], returncode=0)
            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
                mock.patch("Tools.common.subprocess.run", return_value=completed),
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                common.run_command(["steghide", "extract", "-sf", "img.jpg", "-p", "s3cr3t!"])
                common.run_command(["weevely", "generate", "myPass123", "shell.php"])
                common.run_command(["weevely", "http://target/s.php", "connPass456"])

            content = log_path.read_text(encoding="utf-8")
            self.assertNotIn("s3cr3t!", content)
            self.assertNotIn("myPass123", content)
            self.assertNotIn("connPass456", content)
            self.assertIn("'***'", content)

    def test_run_command_strips_windows_quotes_from_str_cmd(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "history.log"
            completed = subprocess.CompletedProcess(args=["ok"], returncode=0)
            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch.object(common.os, "name", "nt"),
                mock.patch("Tools.common.shutil.which", return_value=r"C:\Program Files\App\tool.exe") as mock_which,
                mock.patch("Tools.common.subprocess.run", return_value=completed) as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                common.run_command(r'"C:\Program Files\App\tool.exe" --flag')

            mock_which.assert_called_once_with(r"C:\Program Files\App\tool.exe")
            self.assertEqual(mock_run.call_args.args[0], [r"C:\Program Files\App\tool.exe", "--flag"])

    def test_detect_local_ip_success_and_oserror(self) -> None:
        fake_sock = mock.MagicMock()
        fake_sock.getsockname.return_value = ("192.168.1.42", 54321)
        with (
            mock.patch.object(common, "_get_interface_ip", return_value=None),
            mock.patch("Tools.common.socket.socket", return_value=fake_sock),
        ):
            self.assertEqual(common.detect_local_ip(), "192.168.1.42")
        fake_sock.connect.assert_called_once_with(("8.8.8.8", 80))
        fake_sock.close.assert_called_once()

        err_sock = mock.MagicMock()
        err_sock.connect.side_effect = OSError("network unreachable")
        with (
            mock.patch.object(common, "_get_interface_ip", return_value=None),
            mock.patch("Tools.common.socket.socket", return_value=err_sock),
        ):
            self.assertIsNone(common.detect_local_ip())
        err_sock.close.assert_called_once()

    def test_detect_local_ip_vpn_priority_and_udp_fallback(self) -> None:
        with (
            mock.patch.object(common.os, "name", "posix"),
            mock.patch.object(
                common,
                "_get_interface_ip",
                side_effect=lambda iface: "10.10.14.7" if iface == "tun0" else None,
            ),
            mock.patch("Tools.common.socket.socket") as mock_sock,
        ):
            self.assertEqual(common.detect_local_ip(), "10.10.14.7")
        mock_sock.assert_not_called()

        fallback_sock = mock.MagicMock()
        fallback_sock.getsockname.return_value = ("192.168.56.10", 12345)
        with (
            mock.patch.object(common.os, "name", "posix"),
            mock.patch.object(common, "_get_interface_ip", return_value=None) as mock_iface,
            mock.patch("Tools.common.socket.socket", return_value=fallback_sock),
        ):
            self.assertEqual(common.detect_local_ip(), "192.168.56.10")
        self.assertEqual(mock_iface.call_args_list, [mock.call("tun0"), mock.call("tap0")])
        fallback_sock.connect.assert_called_once_with(("8.8.8.8", 80))

    def test_check_wordlist_health_statuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            wl_dir = Path(tmpdir)
            (wl_dir / "common.txt").write_text("admin\nlogin\n", encoding="utf-8")
            (wl_dir / "fasttrack.txt").write_bytes(b"")
            (wl_dir / "rockyou.txt.gz").write_bytes(b"fake-gz-payload")

            results = common.check_wordlist_health(wl_dir, system_dirs=[])
            self.assertEqual(len(results), len(common.EXPECTED_WORDLISTS))
            by_name = {item["name"]: item for item in results}

            self.assertEqual(by_name["common.txt"]["status"], "ok")
            self.assertGreater(by_name["common.txt"]["size"], 0)
            self.assertEqual(by_name["fasttrack.txt"]["status"], "empty")
            self.assertEqual(by_name["fasttrack.txt"]["size"], 0)
            self.assertEqual(by_name["rockyou.txt"]["status"], "gz_only")
            self.assertGreater(by_name["rockyou.txt"]["size"], 0)
            self.assertEqual(by_name["500-worst-passwords.txt"]["status"], "missing")
            self.assertEqual(by_name["500-worst-passwords.txt"]["size"], 0)

    def test_wordlist_ref_priority_system_fallback_and_gz_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            custom_dir = tmp / "custom"
            local_dir = tmp / "local"
            sys_dir1 = tmp / "sys1"
            sys_dir2 = tmp / "sys2"
            for d in (custom_dir, local_dir, sys_dir1, sys_dir2):
                d.mkdir()

            (custom_dir / "common.txt").write_text("custom\n", encoding="utf-8")
            (local_dir / "common.txt").write_text("local\n", encoding="utf-8")
            (sys_dir1 / "common.txt").write_text("system\n", encoding="utf-8")
            (sys_dir1 / "rockyou.txt").write_text("password123\n", encoding="utf-8")
            (sys_dir2 / "fasttrack.txt.gz").write_bytes(b"fake-gz-data")

            with (
                mock.patch.object(common, "WORDLIST_DIR", local_dir),
                mock.patch.object(common, "SYSTEM_WORDLIST_DIRS", [sys_dir1, sys_dir2]),
            ):
                # 1) Özel klasör en yüksek önceliğe sahip
                common.set_custom_wordlist_dir(custom_dir)
                self.assertEqual(common.wordlist_ref("common.txt"), str(custom_dir / "common.txt"))

                # 2) Özel klasör yoksa Wordlist/ (yerel) kullanılır
                common.set_custom_wordlist_dir(None)
                self.assertEqual(common.wordlist_ref("common.txt"), str(local_dir / "common.txt"))

                # 3) Yerelde yoksa system_dirs fallback kullanılır
                buf_sys = io.StringIO()
                with contextlib.redirect_stdout(buf_sys):
                    res_sys = common.wordlist_ref("rockyou.txt")
                self.assertEqual(res_sys, str(sys_dir1 / "rockyou.txt"))
                self.assertIn("Sistem wordlist kullanılıyor", buf_sys.getvalue())

                # 4) Yalnızca sistemde .gz varsa gunzip -k ipucu verilir
                buf_gz = io.StringIO()
                with contextlib.redirect_stdout(buf_gz):
                    res_gz = common.wordlist_ref("fasttrack.txt")
                self.assertIsNone(res_gz)
                self.assertIn("gunzip -k", buf_gz.getvalue())
                self.assertIn("fasttrack.txt.gz", buf_gz.getvalue())

                # 5) Hiçbir yerde yoksa bulunamadı uyarısı
                buf_miss = io.StringIO()
                with contextlib.redirect_stdout(buf_miss):
                    res_miss = common.wordlist_ref("yok_listesi.txt")
                self.assertIsNone(res_miss)
                self.assertIn("bulunamadı", buf_miss.getvalue())

    def test_check_wordlist_health_system_fallback_and_status_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            wl_dir = tmp / "local_wl"
            sys_dir = tmp / "sys_wl"
            wl_dir.mkdir()
            sys_dir.mkdir()

            (wl_dir / "common.txt").write_text("admin\n", encoding="utf-8")
            (sys_dir / "rockyou.txt").write_text("123456\n", encoding="utf-8")
            (wl_dir / "fasttrack.txt.gz").write_bytes(b"gz-bytes")

            results = common.check_wordlist_health(wl_dir, system_dirs=[sys_dir])
            by_name = {item["name"]: item for item in results}
            self.assertEqual(by_name["common.txt"]["status"], "ok")
            self.assertEqual(by_name["rockyou.txt"]["status"], "system_fallback")
            self.assertEqual(by_name["rockyou.txt"]["path"], str(sys_dir / "rockyou.txt"))
            self.assertGreater(by_name["rockyou.txt"]["size"], 0)
            self.assertEqual(by_name["fasttrack.txt"]["status"], "gz_only")

            buf = io.StringIO()
            with (
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
                mock.patch.object(common, "check_wordlist_health", return_value=results),
                contextlib.redirect_stdout(buf),
            ):
                common.print_tool_status()

            out = buf.getvalue()
            self.assertIn(f"Wordlist: 2 / {len(common.EXPECTED_WORDLISTS)} hazır.", out)
            self.assertIn(f"rockyou.txt (sistem: {sys_dir / 'rockyou.txt'})", out)

    def test_user_config_round_trip_and_corrupt_json_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_path = tmp / "nested" / "config.json"
            custom_dir = tmp / "my_wordlists"

            # Dosya yokken {} döner
            self.assertEqual(common.load_user_config(cfg_path), {})

            # Round-trip: kaydet -> sıfırla -> yükle -> uygula
            common.set_dry_run(True)
            common.set_preview_mode(False)
            common.set_save_output(True)
            common.set_custom_wordlist_dir(custom_dir)

            with mock.patch.object(common, "fix_ownership") as mock_chown:
                self.assertTrue(common.save_user_config(path=cfg_path))
            self.assertTrue(cfg_path.is_file())
            self.assertGreaterEqual(mock_chown.call_count, 1)

            common.set_dry_run(False)
            common.set_preview_mode(True)
            common.set_save_output(False)
            common.set_custom_wordlist_dir(None)

            loaded = common.load_user_config(cfg_path)
            common.apply_user_config(loaded)
            self.assertTrue(common.is_dry_run())
            self.assertFalse(common.is_preview_mode())
            self.assertTrue(common.is_save_output())
            self.assertEqual(common.get_custom_wordlist_dir(), custom_dir)

            # Bozuk JSON ve dict olmayan JSON dayanıklılığı
            cfg_path.write_text("{bozuk json", encoding="utf-8")
            self.assertEqual(common.load_user_config(cfg_path), {})

            cfg_path.write_text('["liste", "dict", "degil"]', encoding="utf-8")
            self.assertEqual(common.load_user_config(cfg_path), {})

            # Yanlış tipli alanlar mevcut ayarları bozmamalı
            common.apply_user_config(
                {
                    "dry_run": "evet",
                    "preview_mode": 1,
                    "save_output": None,
                    "custom_wordlist_dir": 12345,
                }
            )
            self.assertTrue(common.is_dry_run())
            self.assertFalse(common.is_preview_mode())
            self.assertTrue(common.is_save_output())
            self.assertEqual(common.get_custom_wordlist_dir(), custom_dir)

    def test_print_tool_status_and_warn_if_tool_missing(self) -> None:
        installed = {"nmap", "dig", "whois"}

        def fake_which(name: str) -> str | None:
            return f"/usr/bin/{name}" if name in installed else None

        fake_wl = [
            {"name": "common.txt", "status": "ok", "size": 128},
            {"name": "rockyou.txt", "status": "gz_only", "size": 256},
            {"name": "fasttrack.txt", "status": "empty", "size": 0},
            {"name": "500-worst-passwords.txt", "status": "missing", "size": 0},
        ]

        buf = io.StringIO()
        with (
            mock.patch("Tools.common.shutil.which", side_effect=fake_which),
            mock.patch.object(common, "check_wordlist_health", return_value=fake_wl),
            contextlib.redirect_stdout(buf),
        ):
            common.print_tool_status()
            self.assertIsNone(common.warn_if_tool_missing("nmap"))
            warn_msg = common.warn_if_tool_missing("hydra")

        output = buf.getvalue()
        self.assertIn("Araç Kurulum Kontrolü", output)
        self.assertIn("Sistem:", output)
        self.assertIn("Python:", output)
        self.assertIn("Yetki:", output)
        self.assertIn(f"3 / {len(common.REQUIRED_TOOLS)}", output)
        self.assertIn("sudo apt install -y", output)
        self.assertIn("pipx install stegcracker", output)
        self.assertIn("netcat-openbsd", output)
        self.assertIn("Wordlist Sağlık Kontrolü", output)
        self.assertIn("Wordlist: 1 / 4 hazır.", output)
        self.assertIn("gunzip -k", output)
        self.assertIsNotNone(warn_msg)
        self.assertIn("hydra", warn_msg or "")

    def test_print_module_header_tool_bin_warning(self) -> None:
        buf_missing = io.StringIO()
        with (
            mock.patch("Tools.common.shutil.which", return_value=None),
            contextlib.redirect_stdout(buf_missing),
        ):
            common.print_module_header(
                category_title="TEST",
                description="Açıklama",
                options=[("1", "Seçenek")],
                tool_bin="olmayan_arac_xyz",
            )
        self.assertIn("kurulu değil", buf_missing.getvalue())
        self.assertIn("olmayan_arac_xyz", buf_missing.getvalue())

        buf_present = io.StringIO()
        with (
            mock.patch("Tools.common.shutil.which", return_value="/usr/bin/dig"),
            contextlib.redirect_stdout(buf_present),
        ):
            common.print_module_header(
                category_title="TEST",
                description="Açıklama",
                options=[("1", "Seçenek")],
                tool_bin="dig",
            )
        self.assertNotIn("kurulu değil", buf_present.getvalue())

    def test_fix_ownership_sudo_non_root_and_oserror(self) -> None:
        target = Path("/tmp/test_owned_file")

        # 1) POSIX + root + SUDO_UID/SUDO_GID -> os.chown çağrılır
        fake_chown = mock.MagicMock()
        with (
            mock.patch.object(common.os, "name", "posix"),
            mock.patch.object(common, "is_root", return_value=True),
            mock.patch.object(common.os, "chown", fake_chown, create=True),
            mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1001"}, clear=False),
        ):
            common.fix_ownership(target)
        fake_chown.assert_called_once_with(target, 1000, 1001)

        # 2) Root değilken atlanır
        fake_chown.reset_mock()
        with (
            mock.patch.object(common.os, "name", "posix"),
            mock.patch.object(common, "is_root", return_value=False),
            mock.patch.object(common.os, "chown", fake_chown, create=True),
            mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1001"}, clear=False),
        ):
            common.fix_ownership(target)
        fake_chown.assert_not_called()

        # 3) OSError durumunda sessizce dayanıklı kalır
        err_chown = mock.MagicMock(side_effect=OSError("operation not permitted"))
        with (
            mock.patch.object(common.os, "name", "posix"),
            mock.patch.object(common, "is_root", return_value=True),
            mock.patch.object(common.os, "chown", err_chown, create=True),
            mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1001"}, clear=False),
        ):
            common.fix_ownership(target)
        err_chown.assert_called_once_with(target, 1000, 1001)

        # 4) Geçersiz SUDO_UID değerinde ValueError yakalanır
        fake_chown.reset_mock()
        with (
            mock.patch.object(common.os, "name", "posix"),
            mock.patch.object(common, "is_root", return_value=True),
            mock.patch.object(common.os, "chown", fake_chown, create=True),
            mock.patch.dict(os.environ, {"SUDO_UID": "invalid", "SUDO_GID": "1001"}, clear=False),
        ):
            common.fix_ownership(target)
        fake_chown.assert_not_called()

    def test_save_output_tee_and_interactive_tty_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sess_dir = Path(tmpdir) / "htb-tee"
            common.set_active_session("htb-tee", sess_dir)
            self.assertEqual(common.get_outputs_dir(), sess_dir / "outputs")

            common.set_save_output(True)
            self.assertTrue(common.is_save_output())

            # 1) Etkileşimsiz komut: canlı tee ile <session>/outputs/*_nmap.log içine yazar
            fake_proc = mock.MagicMock()
            fake_proc.stdout = io.StringIO("PORT   STATE SERVICE\n22/tcp open  ssh\n")
            fake_proc.returncode = 0
            fake_proc.wait.return_value = 0

            buf = io.StringIO()
            with (
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/nmap"),
                mock.patch("Tools.common.subprocess.Popen", return_value=fake_proc) as mock_popen,
                mock.patch("Tools.common.subprocess.run") as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command(["nmap", "-sV", "10.10.10.10"])

            mock_popen.assert_called_once()
            mock_run.assert_not_called()
            log_files = list((sess_dir / "outputs").glob("*_nmap.log"))
            self.assertEqual(len(log_files), 1)
            saved_text = log_files[0].read_text(encoding="utf-8")
            self.assertIn("22/tcp open  ssh", saved_text)
            self.assertIn("22/tcp open  ssh", buf.getvalue())
            self.assertIn("Çıktı kaydedildi", buf.getvalue())

            # 2) msfconsole (_INTERACTIVE_TOOLS) TTY korur, dosyaya yönlendirmez
            completed_msf = subprocess.CompletedProcess(args=["msfconsole"], returncode=0)
            buf_msf = io.StringIO()
            with (
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/msfconsole"),
                mock.patch("Tools.common.subprocess.Popen") as mock_popen,
                mock.patch("Tools.common.subprocess.run", return_value=completed_msf) as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf_msf),
            ):
                common.run_command(["msfconsole", "-q"])

            mock_popen.assert_not_called()
            mock_run.assert_called_once()
            self.assertIn("Etkileşimli araç (TTY)", buf_msf.getvalue())
            self.assertEqual(list((sess_dir / "outputs").glob("*_msfconsole.log")), [])

            # 3) interactive=True parametresi TTY korur, dosyaya yönlendirmez
            completed_int = subprocess.CompletedProcess(args=["tool"], returncode=0)
            buf_int = io.StringIO()
            with (
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
                mock.patch("Tools.common.subprocess.Popen") as mock_popen,
                mock.patch("Tools.common.subprocess.run", return_value=completed_int) as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf_int),
            ):
                common.run_command(["tool", "--shell"], interactive=True)

            mock_popen.assert_not_called()
            mock_run.assert_called_once()
            self.assertIn("Etkileşimli araç (TTY)", buf_int.getvalue())
            self.assertEqual(list((sess_dir / "outputs").glob("*_tool.log")), [])

            common.set_save_output(False)
            self.assertFalse(common.is_save_output())

    def test_run_command_missing_tool_does_not_create_stdout_or_call_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "out.txt"
            buf = io.StringIO()
            with (
                mock.patch("Tools.common.shutil.which", return_value=None),
                mock.patch("Tools.common.subprocess.run") as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command(["olmayan_arac_xyz", "-v"], stdout_path=str(out_path))

            self.assertFalse(out_path.exists())
            mock_run.assert_not_called()
            self.assertIn("kurulu değil", buf.getvalue())

    def test_run_command_timeout_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "history.log"
            buf = io.StringIO()
            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/ping"),
                mock.patch(
                    "Tools.common.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd=["ping"], timeout=5),
                ),
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command(["ping", "127.0.0.1"], timeout=5)

            self.assertIn("zaman aşımına uğradı (5 sn)", buf.getvalue())
            self.assertTrue(log_path.exists())
            self.assertIn("[rc=?]", log_path.read_text(encoding="utf-8"))

    def test_run_command_forces_shell_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "history.log"
            buf = io.StringIO()
            completed = subprocess.CompletedProcess(args=["echo", "ok"], returncode=0)
            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch("Tools.common.shutil.which", return_value="/bin/echo"),
                mock.patch("Tools.common.subprocess.run", return_value=completed) as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command("echo ok", shell=True)

            self.assertIn("shell=True devre dışı bırakıldı", buf.getvalue())
            mock_run.assert_called_once()
            self.assertIs(mock_run.call_args.kwargs["shell"], False)

    def test_run_command_stdout_path_and_history_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "capture.bin"
            log_path = Path(tmpdir) / "history.log"

            def fake_run(cmd, **kwargs):
                kwargs["stdout"].write(b"payload-output")
                return subprocess.CompletedProcess(args=cmd, returncode=0)

            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
                mock.patch("Tools.common.subprocess.run", side_effect=fake_run),
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                common.run_command(["tool", "--flag"], stdout_path=str(out_path))

            self.assertEqual(out_path.read_bytes(), b"payload-output")
            log_content = log_path.read_text(encoding="utf-8")
            self.assertIn("[rc=0]", log_content)
            self.assertIn("tool --flag", log_content)

    def test_run_command_dry_run_skips_subprocess_and_stdout_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "dry_out.bin"
            common.set_dry_run(True)
            self.assertTrue(common.is_dry_run())
            buf = io.StringIO()
            with (
                mock.patch("Tools.common.subprocess.run") as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command(["nmap", "-sV", "10.10.10.10"], stdout_path=str(out_path))

            mock_run.assert_not_called()
            self.assertFalse(out_path.exists())
            self.assertIn("[DRY-RUN]", buf.getvalue())

    def test_run_command_preview_mode_cancel_and_confirm(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "prev_out.bin"
            log_path = Path(tmpdir) / "history.log"
            common.set_preview_mode(True)
            self.assertTrue(common.is_preview_mode())

            # q ile iptal
            buf = io.StringIO()
            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch("builtins.input", return_value="q"),
                mock.patch("Tools.common.subprocess.run") as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(buf),
            ):
                common.run_command(["tool", "--test"], stdout_path=str(out_path))

            mock_run.assert_not_called()
            self.assertFalse(out_path.exists())
            self.assertIn("iptal edildi", buf.getvalue())

            # Enter ile çalıştırma
            completed = subprocess.CompletedProcess(args=["tool", "--test"], returncode=0)
            with (
                mock.patch.object(common, "HISTORY_LOG_PATH", log_path),
                mock.patch("builtins.input", return_value=""),
                mock.patch("Tools.common.shutil.which", return_value="/usr/bin/tool"),
                mock.patch("Tools.common.subprocess.run", return_value=completed) as mock_run,
                mock.patch.object(common, "_pause_and_clear"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                common.run_command(["tool", "--test"])

            mock_run.assert_called_once()

    def test_history_log_path_follows_active_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            default_log = Path(tmpdir) / "global.log"
            sess_dir = Path(tmpdir) / "my_sess"
            with mock.patch.object(common, "HISTORY_LOG_PATH", default_log):
                self.assertEqual(common.get_history_log_path(), default_log)

                common.set_active_session("my_sess", sess_dir)
                self.assertEqual(common.get_history_log_path(), sess_dir / "history.log")
                common.log_command("nmap -sV 10.10.10.1", 0)
                common.log_command("dig example.com A", 0)

                lines = common.read_history_lines(1)
                self.assertEqual(len(lines), 1)
                self.assertIn("dig example.com A", lines[0])
                self.assertEqual(len(common.read_history_lines(10)), 2)
                self.assertEqual(common.read_history_lines(0), [])
                self.assertEqual(common.read_history_lines(-5), [])

                common.set_active_session(None)
                self.assertEqual(common.get_history_log_path(), default_log)


class TestCodecModule(unittest.TestCase):
    """Tools/codec.py kodlama/çözme ve hata yakalama testleri."""

    def test_base64_base32_hex_url_rot13(self) -> None:
        sample = "CTF{merhaba_dünya! 123}"
        self.assertEqual(codec.b64_decode(codec.b64_encode(sample)), sample)
        self.assertEqual(codec.b32_decode(codec.b32_encode(sample)), sample)
        self.assertEqual(codec.hex_decode(codec.hex_encode(sample)), sample)
        self.assertEqual(codec.hex_decode("43 54 46"), "CTF")

        encoded_url = codec.url_encode("a=1&b=hello world/test")
        self.assertNotIn(" ", encoded_url)
        self.assertEqual(codec.url_decode(encoded_url), "a=1&b=hello world/test")

        self.assertEqual(codec.rot13_transform("Hello CTF 123!"), "Uryyb PGS 123!")
        self.assertEqual(codec.rot13_transform(codec.rot13_transform("Hello CTF!")), "Hello CTF!")

    def test_caesar_shift_and_bruteforce(self) -> None:
        self.assertEqual(codec.caesar_shift("Abc-XyZ 123!", 3), "Def-AbC 123!")
        self.assertEqual(codec.caesar_shift("Def-AbC 123!", -3), "Abc-XyZ 123!")

        results = codec.caesar_bruteforce("Khoor")
        self.assertEqual(len(results), 25)
        self.assertEqual([shift for shift, _ in results], list(range(1, 26)))
        self.assertIn((23, "Hello"), results)

    def test_binary_encode_decode(self) -> None:
        bits = codec.binary_encode("CTF")
        self.assertEqual(bits, "01000011 01010100 01000110")
        self.assertEqual(codec.binary_decode(bits), "CTF")
        self.assertEqual(codec.binary_decode(bits.replace(" ", "")), "CTF")

    def test_invalid_inputs_raise_errors(self) -> None:
        with self.assertRaises((ValueError, binascii.Error)):
            codec.b64_decode("!!!gecersiz!!!")
        with self.assertRaises(ValueError):
            codec.b64_decode("   ")
        with self.assertRaises((ValueError, binascii.Error)):
            codec.b32_decode("1890====")
        with self.assertRaises(ValueError):
            codec.hex_decode("zzzz")
        with self.assertRaises(ValueError):
            codec.binary_decode("01010")
        with self.assertRaises(ValueError):
            codec.binary_decode("01000012")
        with self.assertRaises(ValueError):
            codec.binary_decode("01000011 0101")

    def test_xor_bytes_and_single_byte_bruteforce(self) -> None:
        plaintext = b"The quick brown fox jumps over the lazy dog in this CTF challenge"
        key_multi = b"CTF"
        encrypted_multi = codec.xor_bytes(plaintext, key_multi)
        self.assertNotEqual(encrypted_multi, plaintext)
        self.assertEqual(codec.xor_bytes(encrypted_multi, key_multi), plaintext)

        with self.assertRaises(ValueError):
            codec.xor_bytes(plaintext, b"")

        encrypted_single = codec.xor_bytes(plaintext, bytes([0x42]))
        results = codec.xor_single_byte_bruteforce(encrypted_single, top_n=5)
        self.assertEqual(len(results), 5)
        self.assertEqual(results[0][0], 0x42)
        self.assertEqual(results[0][2], plaintext.decode("ascii"))

        with self.assertRaises(ValueError):
            codec.xor_single_byte_bruteforce(b"", top_n=5)
        with self.assertRaises(ValueError):
            codec.xor_single_byte_bruteforce(b"abc", top_n=0)

    def test_decode_jwt_valid_and_invalid(self) -> None:
        def b64url(obj: dict[str, object]) -> str:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

        header = {"alg": "HS256", "typ": "JWT"}
        payload = {"sub": "admin", "iat": 1700000000, "exp": 1700003600, "role": "ctf"}
        token = f"{b64url(header)}.{b64url(payload)}.fake_sig_123"
        decoded = codec.decode_jwt(token)

        self.assertEqual(decoded["header"], header)
        self.assertEqual(decoded["payload"], payload)
        self.assertTrue(decoded["signature_present"])
        self.assertEqual(decoded["alg"], "HS256")
        self.assertEqual(decoded["sub"], "admin")
        self.assertEqual(decoded["iat"], 1700000000)
        self.assertEqual(decoded["exp"], 1700003600)

        unsigned_token = f"{b64url({'alg': 'none'})}.{b64url({'sub': 'guest'})}."
        self.assertFalse(codec.decode_jwt(unsigned_token)["signature_present"])

        for bad in ("sadece.iki", "", "!!!.!!!.sig", f"{b64url(header)}..sig"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    codec.decode_jwt(bad)

    def test_morse_and_html_encode_decode(self) -> None:
        encoded_morse = codec.morse_encode("SOS CTF 42")
        self.assertEqual(encoded_morse, "... --- ... / -.-. - ..-. / ....- ..---")
        self.assertEqual(codec.morse_decode(encoded_morse), "SOS CTF 42")

        with self.assertRaises(ValueError):
            codec.morse_encode("   ")
        with self.assertRaises(ValueError):
            codec.morse_encode("Türkçe~")
        with self.assertRaises(ValueError):
            codec.morse_decode("........")

        raw_html = '<script>alert("xss" & \'1\')</script>'
        enc_html = codec.html_encode(raw_html)
        self.assertNotIn("<script>", enc_html)
        self.assertIn("&lt;script&gt;", enc_html)
        self.assertIn("&quot;xss&quot;", enc_html)
        self.assertEqual(codec.html_decode(enc_html), raw_html)


class TestForensicsModule(unittest.TestCase):
    """Tools/forensics.py hash, magic bytes, strings ve flag arama testleri."""

    def test_compute_file_hashes_over_64kb_chunk(self) -> None:
        payload = (b"CTF_FORENSICS_BLOCK_" * 4000) + b"tail"  # > 64KB
        self.assertGreater(len(payload), forensics.CHUNK_SIZE)
        with tempfile.TemporaryDirectory() as tmpdir:
            fpath = Path(tmpdir) / "blob.bin"
            fpath.write_bytes(payload)
            hashes = forensics.compute_file_hashes(fpath)

        self.assertEqual(hashes["md5"], hashlib.md5(payload).hexdigest())
        self.assertEqual(hashes["sha1"], hashlib.sha1(payload).hexdigest())
        self.assertEqual(hashes["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(hashes["sha512"], hashlib.sha512(payload).hexdigest())

    def test_identify_magic_bytes_and_mismatch_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            png_ok = tmp / "image.png"
            png_ok.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
            info_ok = forensics.identify_magic_bytes(png_ok)
            self.assertEqual(info_ok["detected"], "PNG")
            self.assertEqual(info_ok["extension"], ".png")
            self.assertFalse(info_ok["mismatch"])

            png_disguised = tmp / "secret.txt"
            png_disguised.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
            info_bad = forensics.identify_magic_bytes(png_disguised)
            self.assertEqual(info_bad["detected"], "PNG")
            self.assertEqual(info_bad["extension"], ".txt")
            self.assertTrue(info_bad["mismatch"])

            unknown_file = tmp / "raw.dat"
            unknown_file.write_bytes(b"\x01\x02\x03\x04\x05\x06")
            info_unk = forensics.identify_magic_bytes(unknown_file)
            self.assertEqual(info_unk["detected"], "Bilinmiyor")
            self.assertFalse(info_unk["mismatch"])

    def test_extract_strings_and_find_flag_patterns(self) -> None:
        raw = (
            b"\x00\x01ab\x00"
            b"flag{alpha_1}\x00\xff"
            b"noise CTF{beta_2} more\x00"
            b"THM{gamma_3}\x00"
            b"htb{delta_4}\x00"
            b"flag{alpha_1}\x00"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            fpath = Path(tmpdir) / "sample.bin"
            fpath.write_bytes(raw)
            strings_list = forensics.extract_strings(fpath, min_len=4)
            limited = forensics.extract_strings(fpath, min_len=4, max_bytes=18)

        self.assertNotIn("ab", strings_list)
        self.assertIn("flag{alpha_1}", strings_list)
        self.assertEqual(limited, ["flag{alpha_1}"])

        flags = forensics.find_flag_patterns(strings_list)
        self.assertEqual(flags, ["flag{alpha_1}", "CTF{beta_2}", "THM{gamma_3}", "htb{delta_4}"])

        with self.assertRaises(ValueError):
            forensics.extract_strings(Path("irrelevant"), min_len=0)
        with self.assertRaises(ValueError):
            forensics.extract_strings(Path("irrelevant"), max_bytes=-1)

    def test_compute_shannon_entropy_empty_low_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            empty_f = tmp / "empty.bin"
            empty_f.write_bytes(b"")
            res_empty = forensics.compute_shannon_entropy(empty_f)
            self.assertEqual(res_empty["entropy"], 0.0)
            self.assertEqual(res_empty["size"], 0)

            low_f = tmp / "low.txt"
            low_f.write_bytes(b"A" * 2048)
            res_low = forensics.compute_shannon_entropy(low_f)
            self.assertEqual(res_low["entropy"], 0.0)
            self.assertEqual(res_low["size"], 2048)
            self.assertIn("Düşük", str(res_low["interpretation"]))

            high_f = tmp / "high.bin"
            high_f.write_bytes(bytes(range(256)) * 16)
            res_high = forensics.compute_shannon_entropy(high_f)
            self.assertEqual(res_high["entropy"], 8.0)
            self.assertEqual(res_high["size"], 4096)
            self.assertIn("Yüksek", str(res_high["interpretation"]))

    def test_inspect_archive_zip_and_tar_without_extracting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # 1) ZIP: normal + ZipSlip + şifreli bayrak (flag_bits & 0x1)
            zip_path = tmp / "sample.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("notes/readme.txt", "merhaba")
                zf.writestr("../../evil.txt", "zipslip")
                zf.writestr("secret.txt", b"encrypted-placeholder")

            # ZipFile.writestr flag_bits'i sıfırladığı için CD kaydında 0x1 şifre bayrağını işaretle
            raw_zip = bytearray(zip_path.read_bytes())
            pos = 0
            while True:
                idx = raw_zip.find(b"PK\x01\x02", pos)
                if idx == -1:
                    break
                fn_len = struct.unpack_from("<H", raw_zip, idx + 28)[0]
                fname = bytes(raw_zip[idx + 46 : idx + 46 + fn_len])
                if fname == b"secret.txt":
                    raw_zip[idx + 8] |= 0x01
                pos = idx + 4
            zip_path.write_bytes(bytes(raw_zip))

            zip_info = forensics.inspect_archive(zip_path)
            self.assertEqual(zip_info["format"], "zip")
            self.assertEqual(zip_info["total_entries"], 3)
            self.assertIn("../../evil.txt", zip_info["suspicious_paths"])
            self.assertIn("secret.txt", zip_info["encrypted_entries"])
            self.assertFalse((tmp / "notes").exists())
            self.assertFalse((tmp / "secret.txt").exists())

            # 2) TAR: normal + ZipSlip yolu + şüpheli symlink
            tar_path = tmp / "sample.tar"
            with tarfile.open(tar_path, "w") as tf:
                payload = b"hello tar"
                ti = tarfile.TarInfo("dir/ok.txt")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))

                bad_ti = tarfile.TarInfo("../escape.txt")
                bad_ti.size = len(payload)
                tf.addfile(bad_ti, io.BytesIO(payload))

                sym_ti = tarfile.TarInfo("link.txt")
                sym_ti.type = tarfile.SYMTYPE
                sym_ti.linkname = "/etc/passwd"
                tf.addfile(sym_ti)

            tar_info = forensics.inspect_archive(tar_path)
            self.assertEqual(tar_info["format"], "tar")
            self.assertEqual(tar_info["total_entries"], 3)
            self.assertIn("../escape.txt", tar_info["suspicious_paths"])
            self.assertIn("link.txt", tar_info["suspicious_paths"])
            self.assertFalse((tmp / "dir").exists())

            # 3) Desteklenmeyen dosya
            plain = tmp / "plain.txt"
            plain.write_text("arşiv değil", encoding="utf-8")
            with self.assertRaises(ValueError):
                forensics.inspect_archive(plain)

    def test_inspect_png_chunks_text_iend_trailing_and_invalid(self) -> None:
        def make_chunk(chunk_type: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

        ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
        text_data = b"Comment\x00flag{png_metadata_ok}"
        itxt_data = b"Author\x00\x01\x00en\x00Author\x00" + zlib.compress(b"CTF-Tester")
        trailing = b"EXTRA_DATA_123"
        png_bytes = (
            forensics.PNG_SIGNATURE
            + make_chunk(b"IHDR", ihdr_data)
            + make_chunk(b"tEXt", text_data)
            + make_chunk(b"iTXt", itxt_data)
            + make_chunk(b"IEND", b"")
            + trailing
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            png_path = tmp / "test.png"
            png_path.write_bytes(png_bytes)

            info = forensics.inspect_png_chunks(png_path)
            self.assertTrue(info["iend_found"])
            self.assertEqual(info["trailing_bytes"], len(trailing))
            chunk_types = [c["type"] for c in info["chunks"]]
            self.assertEqual(chunk_types, ["IHDR", "tEXt", "iTXt", "IEND"])
            self.assertEqual(len(info["text_entries"]), 2)
            self.assertEqual(info["text_entries"][0]["keyword"], "Comment")
            self.assertEqual(info["text_entries"][0]["text"], "flag{png_metadata_ok}")
            self.assertEqual(info["text_entries"][1]["text"], "CTF-Tester")

            not_png = tmp / "fake.png"
            not_png.write_bytes(b"NOT_A_PNG_FILE")
            with self.assertRaises(ValueError):
                forensics.inspect_png_chunks(not_png)


class TestSubnetCalcModule(unittest.TestCase):
    """Tools/subnet_calc.py IPv4/IPv6 CIDR ve üyelik kontrol testleri."""

    def test_ipv4_24_31_32(self) -> None:
        s24 = subnet_calc.calculate_subnet("192.168.10.42/24")
        self.assertEqual(s24["version"], 4)
        self.assertEqual(s24["network"], "192.168.10.0")
        self.assertEqual(s24["broadcast"], "192.168.10.255")
        self.assertEqual(s24["netmask"], "255.255.255.0")
        self.assertEqual(s24["usable_hosts"], 254)
        self.assertEqual(s24["first_host"], "192.168.10.1")
        self.assertEqual(s24["last_host"], "192.168.10.254")

        s31 = subnet_calc.calculate_subnet("10.0.0.0/31")
        self.assertEqual(s31["usable_hosts"], 2)
        self.assertEqual(s31["first_host"], "10.0.0.0")
        self.assertEqual(s31["last_host"], "10.0.0.1")

        s32 = subnet_calc.calculate_subnet("10.0.0.5/32")
        self.assertEqual(s32["usable_hosts"], 1)
        self.assertEqual(s32["first_host"], "10.0.0.5")
        self.assertEqual(s32["last_host"], "10.0.0.5")

    def test_ipv6_64_128(self) -> None:
        s64 = subnet_calc.calculate_subnet("2001:db8::1/64")
        self.assertEqual(s64["version"], 6)
        self.assertEqual(s64["network"], "2001:db8::")
        self.assertIsNone(s64["broadcast"])
        self.assertEqual(s64["usable_hosts"], 2**64)

        s128 = subnet_calc.calculate_subnet("2001:db8::1/128")
        self.assertEqual(s128["usable_hosts"], 1)
        self.assertEqual(s128["first_host"], "2001:db8::1")
        self.assertEqual(s128["last_host"], "2001:db8::1")

    def test_is_ip_in_subnet_and_invalid_cidr(self) -> None:
        self.assertTrue(subnet_calc.is_ip_in_subnet("192.168.1.50", "192.168.1.0/24"))
        self.assertFalse(subnet_calc.is_ip_in_subnet("192.168.2.50", "192.168.1.0/24"))
        self.assertTrue(subnet_calc.is_ip_in_subnet("2001:db8::42", "2001:db8::/64"))
        self.assertFalse(subnet_calc.is_ip_in_subnet("192.168.1.1", "2001:db8::/64"))

        with self.assertRaises(ValueError):
            subnet_calc.calculate_subnet("999.999.999.999/24")
        with self.assertRaises(ValueError):
            subnet_calc.calculate_subnet("")
        with self.assertRaises(ValueError):
            subnet_calc.is_ip_in_subnet("not-an-ip", "10.0.0.0/8")
        with self.assertRaises(ValueError):
            subnet_calc.is_ip_in_subnet("10.0.0.1", "10.0.0.0/99")


class TestReferenceModule(unittest.TestCase):
    """Tools/reference.py port arama ve referans veri tabloları testleri."""

    def test_search_ports_by_number_and_keyword(self) -> None:
        self.assertEqual(len(reference.COMMON_PORTS), 18)
        self.assertEqual(len(reference.search_ports("")), 18)

        by_num = reference.search_ports("22")
        self.assertTrue(any(p[0] == 22 and "SSH" in p[1] for p in by_num))

        by_kw = reference.search_ports("smb")
        self.assertTrue(any(p[0] == 445 for p in by_kw))

        self.assertEqual(reference.search_ports("olmayan_servis_xyz"), [])

    def test_reference_tables_populated(self) -> None:
        self.assertGreaterEqual(len(reference.HTTP_STATUS_CODES), 20)
        groups = {str(code)[0] for code, _, _ in reference.HTTP_STATUS_CODES}
        self.assertEqual(groups, {"1", "2", "3", "4", "5"})

        dns_types = {rtype for rtype, _, _ in reference.DNS_RECORDS}
        for expected in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR", "SOA", "SRV"):
            self.assertIn(expected, dns_types)

        self.assertEqual(len(reference.CTF_METHODOLOGY), 6)
        for stage, summary, steps in reference.CTF_METHODOLOGY:
            self.assertTrue(stage.strip())
            self.assertTrue(summary.strip())
            self.assertGreaterEqual(len(steps), 1)

    def test_hash_signatures_guess_and_regex_net_cards(self) -> None:
        self.assertGreaterEqual(len(reference.HASH_SIGNATURES), 15)
        for entry in reference.HASH_SIGNATURES:
            for key in ("algorithm", "length", "prefix", "john_format", "note"):
                self.assertIn(key, entry)

        md5_algos = {item["algorithm"] for item in reference.guess_hash_by_length("a" * 32)}
        self.assertTrue({"MD5", "NTLM", "LM"}.issubset(md5_algos))

        sha256_algos = {item["algorithm"] for item in reference.guess_hash_by_length("0123456789abcdef" * 4)}
        self.assertEqual(sha256_algos, {"SHA-256"})

        mysql_algos = {item["algorithm"] for item in reference.guess_hash_by_length("*" + "a" * 40)}
        self.assertEqual(mysql_algos, {"MySQL 4.1+"})

        bcrypt_sample = "$2b$12$" + "a" * 53
        self.assertEqual(reference.guess_hash_by_length(bcrypt_sample)[0]["algorithm"], "bcrypt")
        self.assertEqual(reference.guess_hash_by_length("$6$saltsalt$hashbody")[0]["algorithm"], "SHA-512-crypt")
        self.assertEqual(reference.guess_hash_by_length("$argon2id$v=19$m=65536")[0]["algorithm"], "Argon2")
        self.assertEqual(reference.guess_hash_by_length(""), [])
        self.assertEqual(reference.guess_hash_by_length("zzzz_not_a_hash"), [])

        self.assertIn("regex", reference.REGEX_AND_NET_CARDS)
        self.assertIn("net_sys", reference.REGEX_AND_NET_CARDS)
        self.assertGreaterEqual(len(reference.REGEX_AND_NET_CARDS["regex"]), 5)
        self.assertGreaterEqual(len(reference.REGEX_AND_NET_CARDS["net_sys"]), 5)
        for title, pattern, desc in reference.REGEX_AND_NET_CARDS["regex"]:
            self.assertTrue(title.strip())
            self.assertTrue(desc.strip())
            re.compile(pattern)


class TestSessionManagerModule(unittest.TestCase):
    """Tools/session_mgr.py oturum, not, geçmiş ve write-up testleri."""

    def setUp(self) -> None:
        self._prev_session = common.get_active_session()
        common.set_active_session(None)

    def tearDown(self) -> None:
        if self._prev_session is None:
            common.set_active_session(None)
        else:
            common.set_active_session(self._prev_session[0], self._prev_session[1])

    def test_sanitize_session_name_and_traversal_blocking(self) -> None:
        self.assertEqual(session_mgr.sanitize_session_name("htb-lame"), "htb-lame")

        traversed = session_mgr.sanitize_session_name("../../etc/passwd")
        self.assertNotIn("..", traversed)
        self.assertNotIn("/", traversed)
        self.assertNotIn("\\", traversed)

        for bad in ("", "   ", "..", "../../../", r"..\..", "CON", "nul.txt"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    session_mgr.sanitize_session_name(bad)

    def test_session_lifecycle_notes_history_writeup_and_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            name, sess_dir = session_mgr.start_session("thm-blue", base_dir=base)
            self.assertEqual(name, "thm-blue")
            self.assertEqual(sess_dir.parent, base.resolve())
            notes_path = sess_dir / "notes.md"
            self.assertTrue(notes_path.exists())
            self.assertEqual(common.get_active_session(), (name, sess_dir))

            # Not ekleme ve mevcut notes.md'nin tekrar start_session'da korunması
            returned_notes = session_mgr.append_note("Port 445 SMBv1 açık tespit edildi.")
            self.assertEqual(returned_notes, notes_path)
            session_mgr.start_session("thm-blue", base_dir=base)
            self.assertIn("Port 445 SMBv1 açık tespit edildi.", notes_path.read_text(encoding="utf-8"))

            with self.assertRaises(ValueError):
                session_mgr.append_note("   ")

            # Oturum geçmişi loglama ve okuma
            common.log_command("nmap -sV 10.10.10.40", 0)
            lines = common.read_history_lines(10)
            self.assertEqual(len(lines), 1)
            self.assertIn("nmap -sV 10.10.10.40", lines[0])

            # Write-up üretimi
            writeup_path = session_mgr.generate_writeup(history_limit=10)
            self.assertEqual(writeup_path, sess_dir / "writeup.md")
            writeup_text = writeup_path.read_text(encoding="utf-8")
            self.assertIn("# thm-blue - CTF Write-up", writeup_text)
            self.assertIn("Port 445 SMBv1 açık tespit edildi.", writeup_text)
            self.assertIn("nmap -sV 10.10.10.40", writeup_text)

            # Aktif oturum kapatma (dosyalar korunur)
            with contextlib.redirect_stdout(io.StringIO()):
                session_mgr._handle_close_session()
            self.assertIsNone(common.get_active_session())
            self.assertTrue(notes_path.exists())
            self.assertTrue(writeup_path.exists())

    def test_list_sessions_search_and_export_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            self.assertEqual(session_mgr.list_sessions(base / "nonexistent"), [])

            _, dir_b = session_mgr.start_session("zeta-box", base_dir=base)
            session_mgr.append_note("XSS testi: <script>alert('xss')</script> ve Port 8080")
            common.log_command("curl -I http://10.10.10.5:8080/login", 0)

            _, dir_a = session_mgr.start_session("alpha-box", base_dir=base)
            session_mgr.generate_writeup(session_dir=dir_a)

            sessions = session_mgr.list_sessions(base)
            self.assertEqual([s["name"] for s in sessions], ["alpha-box", "zeta-box"])
            self.assertTrue(sessions[0]["has_writeup"])
            self.assertFalse(sessions[1]["has_writeup"])
            self.assertGreater(sessions[1]["note_lines"], 0)
            self.assertEqual(sessions[1]["history_lines"], 1)

            # Arama (case-insensitive, notes.md + history.log)
            hits = session_mgr.search_session("8080", session_dir=dir_b)
            hit_files = {fname for fname, _, _ in hits}
            self.assertEqual(hit_files, {"notes.md", "history.log"})
            with self.assertRaises(ValueError):
                session_mgr.search_session("   ", session_dir=dir_b)

            # HTML export (XSS escape + CSP)
            html_path = session_mgr.export_session_report("html", session_dir=dir_b, history_limit=10)
            self.assertEqual(html_path, dir_b / "writeup.html")
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("Content-Security-Policy", html_text)
            self.assertNotIn("<script>alert('xss')</script>", html_text)
            self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html_text)

            # JSON export
            json_path = session_mgr.export_session_report("json", session_dir=dir_b, history_limit=10)
            self.assertEqual(json_path, dir_b / "report.json")
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["session"], "zeta-box")
            self.assertIn("Port 8080", data["notes"])
            self.assertEqual(len(data["history"]), 1)

            # Geçersiz format
            with self.assertRaises(ValueError):
                session_mgr.export_session_report("xml", session_dir=dir_b)

    def test_list_session_outputs_and_reports_include_outputs_xss_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            with mock.patch.object(common, "fix_ownership") as mock_chown:
                _, sess_dir = session_mgr.start_session("outputs-box", base_dir=base)
                self.assertEqual(session_mgr.list_session_outputs(sess_dir), [])

                out_dir = sess_dir / "outputs"
                out_dir.mkdir(parents=True, exist_ok=True)
                f_b = out_dir / "20270101_120100_nmap.log"
                f_a = out_dir / "20270101_120000_dig.log"
                f_b.write_text("open 80\n", encoding="utf-8")
                f_a.write_text("A 10.10.10.10\n", encoding="utf-8")
                (out_dir / "subdir").mkdir()

                listed = session_mgr.list_session_outputs(sess_dir)
                self.assertEqual([p.name for p in listed], [f_a.name, f_b.name])

                # writeup.md içine dahil edilmesi
                wu_path = session_mgr.generate_writeup(session_dir=sess_dir)
                wu_text = wu_path.read_text(encoding="utf-8")
                self.assertIn("Kaydedilen Araç Çıktıları", wu_text)
                self.assertIn(f"`outputs/{f_a.name}`", wu_text)
                self.assertIn(f"`outputs/{f_b.name}`", wu_text)

                # report.json içine "outputs" listesi olarak dahil edilmesi
                json_path = session_mgr.export_session_report("json", session_dir=sess_dir)
                report_data = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(report_data["outputs"], [f_a.name, f_b.name])

                # writeup.html XSS-güvenli escape doğrulaması (özel karakterli dosya adı dahil)
                fake_outputs = [f_a, Path("<img src=x onerror=alert('out')>.log")]
                with mock.patch.object(session_mgr, "list_session_outputs", return_value=fake_outputs):
                    html_path = session_mgr.export_session_report("html", session_dir=sess_dir)
                html_text = html_path.read_text(encoding="utf-8")
                self.assertIn("Kaydedilen Araç Çıktıları (2 dosya)", html_text)
                self.assertIn(f"outputs/{f_a.name}", html_text)
                self.assertNotIn("<img src=x onerror=alert('out')>", html_text)
                self.assertIn("&lt;img src=x onerror=alert(&#x27;out&#x27;)&gt;.log", html_text)

                self.assertGreaterEqual(mock_chown.call_count, 4)


class TestNetworkModules(unittest.TestCase):
    """Tools/dig.py, Tools/whois.py ve Tools/ping_traceroute.py akış testleri."""

    def setUp(self) -> None:
        self._prev_target_host = common.get_last_target("host")
        self._prev_target_ip = common.get_last_target("ip")
        self._prev_dry_run = common.is_dry_run()
        self._prev_preview = common.is_preview_mode()
        self._prev_save_output = common.is_save_output()
        self._prev_custom_wl_dir = common.get_custom_wordlist_dir()
        self._prev_session = common.get_active_session()
        common.set_last_target("", kind="host")
        common.set_last_target("", kind="ip")
        common.set_dry_run(False)
        common.set_preview_mode(False)
        common.set_save_output(False)
        common.set_custom_wordlist_dir(None)
        common.set_active_session(None)

    def tearDown(self) -> None:
        common.set_last_target(self._prev_target_host, kind="host")
        common.set_last_target(self._prev_target_ip, kind="ip")
        common.set_dry_run(self._prev_dry_run)
        common.set_preview_mode(self._prev_preview)
        common.set_save_output(self._prev_save_output)
        common.set_custom_wordlist_dir(self._prev_custom_wl_dir)
        if self._prev_session is None:
            common.set_active_session(None)
        else:
            common.set_active_session(self._prev_session[0], self._prev_session[1])

    def test_dig_option_7_record_a_with_timeout_20(self) -> None:
        with (
            mock.patch.object(dig, "clear_output_area"),
            mock.patch.object(dig, "run_command") as mock_run,
            mock.patch("builtins.input", side_effect=["7", "1", "example.com", "0"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            dig.run()

        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0], ["dig", "example.com", "A"])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 20)

    def test_whois_option_1_with_timeout_30(self) -> None:
        with (
            mock.patch.object(whois, "clear_output_area"),
            mock.patch.object(whois, "run_command") as mock_run,
            mock.patch("builtins.input", side_effect=["1", "example.com", "0"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            whois.run()

        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0], ["whois", "example.com"])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 30)

    def test_ping_traceroute_options_1_and_3_timeouts(self) -> None:
        count_flag = "-n" if os.name == "nt" else "-c"
        expected_trace = ["tracert", "10.10.10.1"] if os.name == "nt" else ["traceroute", "10.10.10.1"]

        with (
            mock.patch.object(ping_traceroute, "clear_output_area"),
            mock.patch.object(ping_traceroute, "run_command") as mock_run,
            mock.patch("builtins.input", side_effect=["1", "10.10.10.1", "3", "10.10.10.1", "0"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            ping_traceroute.run()

        self.assertEqual(mock_run.call_count, 2)
        first_call, second_call = mock_run.call_args_list
        self.assertEqual(first_call.args[0], ["ping", count_flag, "4", "10.10.10.1"])
        self.assertEqual(first_call.kwargs.get("timeout"), 30)
        self.assertEqual(second_call.args[0], expected_trace)
        self.assertEqual(second_call.kwargs.get("timeout"), 60)

    def test_ping_traceroute_option_4_linux_non_root_sudo_warning(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(ping_traceroute.os, "name", "posix"),
            mock.patch.object(ping_traceroute, "is_root", return_value=False),
            mock.patch.object(ping_traceroute, "clear_output_area"),
            mock.patch.object(ping_traceroute, "run_command") as mock_run,
            mock.patch("builtins.input", side_effect=["4", "10.10.10.1", "0"]),
            contextlib.redirect_stdout(buf),
        ):
            ping_traceroute.run()

        output = buf.getvalue()
        self.assertIn("sudo", output.lower())
        self.assertIn("traceroute -I", output)
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0], ["traceroute", "-I", "10.10.10.1"])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 60)

    def test_openvpn_option_2_daemon_with_and_without_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ovpn_path = Path(tmpdir) / "thm.ovpn"
            ovpn_path.write_text("client\n", encoding="utf-8")
            log_path = Path(tmpdir) / "vpn.log"

            # Log dosyası olmadan --daemon
            with (
                mock.patch.object(openvpn, "clear_output_area"),
                mock.patch.object(openvpn, "is_root", return_value=True),
                mock.patch.object(openvpn, "run_command") as mock_run,
                mock.patch("builtins.input", side_effect=["2", str(ovpn_path), "", "0"]),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                openvpn.run()

            mock_run.assert_called_once()
            self.assertEqual(
                mock_run.call_args.args[0],
                ["openvpn", "--config", str(ovpn_path), "--daemon"],
            )
            self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 15)
            post_note = mock_run.call_args.kwargs.get("post_note") or ""
            self.assertIn("tun0", post_note)
            self.assertIn("sudo pkill openvpn", post_note)

            # Opsiyonel --log dosyası ile --daemon (tırnaklı giriş temizlenir)
            with (
                mock.patch.object(openvpn, "clear_output_area"),
                mock.patch.object(openvpn, "is_root", return_value=True),
                mock.patch.object(openvpn, "run_command") as mock_run,
                mock.patch("builtins.input", side_effect=["2", str(ovpn_path), f'"{log_path}"', "0"]),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                openvpn.run()

            mock_run.assert_called_once()
            self.assertEqual(
                mock_run.call_args.args[0],
                ["openvpn", "--config", str(ovpn_path), "--daemon", "--log", str(log_path)],
            )
            self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 15)

    def test_openvpn_option_3_status_check_timeout_10(self) -> None:
        # Linux: ip -br a + tespit edilen tun0 IP
        buf_posix = io.StringIO()
        with (
            mock.patch.object(openvpn.os, "name", "posix"),
            mock.patch.object(openvpn, "clear_output_area"),
            mock.patch.object(openvpn, "is_root", return_value=True),
            mock.patch.object(openvpn, "detect_local_ip", return_value="10.10.14.9"),
            mock.patch.object(openvpn, "run_command") as mock_run,
            mock.patch("builtins.input", side_effect=["3", "0"]),
            contextlib.redirect_stdout(buf_posix),
        ):
            openvpn.run()

        self.assertIn("10.10.14.9", buf_posix.getvalue())
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0], ["ip", "-br", "a"])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 10)

        # Windows: ipconfig + IP tespit edilemedi uyarısı
        buf_nt = io.StringIO()
        with (
            mock.patch.object(openvpn.os, "name", "nt"),
            mock.patch.object(openvpn, "clear_output_area"),
            mock.patch.object(openvpn, "is_root", return_value=True),
            mock.patch.object(openvpn, "detect_local_ip", return_value=None),
            mock.patch.object(openvpn, "run_command") as mock_run,
            mock.patch("builtins.input", side_effect=["3", "0"]),
            contextlib.redirect_stdout(buf_nt),
        ):
            openvpn.run()

        self.assertIn("tespit edilemedi", buf_nt.getvalue())
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0], ["ipconfig"])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 10)

    def test_module_headers_pass_tool_bin(self) -> None:
        targets = [
            (dig, "dig"),
            (whois, "whois"),
            (ping_traceroute, "ping"),
            (exiftool, "exiftool"),
            (openvpn, "openvpn"),
        ]
        for mod, expected_bin in targets:
            with self.subTest(module=mod.__name__, tool_bin=expected_bin):
                with (
                    mock.patch.object(mod, "clear_output_area"),
                    mock.patch.object(mod, "print_module_header") as mock_header,
                    mock.patch("builtins.input", side_effect=["0"]),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    mod.run()
                mock_header.assert_called_once()
                self.assertEqual(mock_header.call_args.kwargs.get("tool_bin"), expected_bin)


class TestWebInspectModule(unittest.TestCase):
    """Tools/web_inspect.py URL normalleştirme, HTTP header, robots/sitemap ve TLS sertifika testleri."""

    @staticmethod
    def _make_headers(pairs: list[tuple[str, str]]) -> Message:
        msg = Message()
        for key, value in pairs:
            msg.add_header(key, value)
        return msg

    def test_normalize_http_url_schemes_443_ipv6_and_invalid(self) -> None:
        self.assertEqual(web_inspect.normalize_http_url("example.com"), "http://example.com")
        self.assertEqual(
            web_inspect.normalize_http_url("  example.com/login?next=/  "),
            "http://example.com/login?next=/",
        )
        self.assertEqual(
            web_inspect.normalize_http_url("example.com:443/admin"),
            "https://example.com:443/admin",
        )
        self.assertEqual(
            web_inspect.normalize_http_url("HTTPS://target.local:8443/api"),
            "https://target.local:8443/api",
        )
        self.assertEqual(
            web_inspect.normalize_http_url("[::1]:8080/test"),
            "http://[::1]:8080/test",
        )
        self.assertEqual(
            web_inspect.normalize_http_url("[2001:db8::1]:443/tls"),
            "https://[2001:db8::1]:443/tls",
        )
        self.assertEqual(
            web_inspect.normalize_http_url("https://[::1]/index"),
            "https://[::1]/index",
        )

        invalid_urls = [
            "",
            "   ",
            "ftp://example.com/file",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "http:///no-host",
            "http://example.com\r\nInjected: 1",
        ]
        for bad in invalid_urls:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    web_inspect.normalize_http_url(bad)

    def test_inspect_http_headers_200_and_httperror_403_cookies_and_security(self) -> None:
        # 1) Mocked 200 yanıtı + 2 Set-Cookie + 3/6 güvenlik başlığı
        headers_200 = self._make_headers(
            [
                ("Server", "nginx/1.24.0"),
                ("X-Powered-By", "PHP/8.2"),
                ("Content-Security-Policy", "default-src 'self'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Content-Type-Options", "nosniff"),
                ("Set-Cookie", "sid=abc123; HttpOnly; Secure; SameSite=Strict"),
                ("Set-Cookie", "theme=dark; Path=/"),
            ]
        )
        fake_resp = mock.MagicMock()
        fake_resp.status = 200
        fake_resp.geturl.return_value = "https://example.com/home"
        fake_resp.headers = headers_200

        captured_req: list[object] = []

        def fake_urlopen_200(req, timeout=10):
            captured_req.append(req)
            return fake_resp

        with mock.patch("Tools.web_inspect.urllib.request.urlopen", side_effect=fake_urlopen_200):
            res_200 = web_inspect.inspect_http_headers("example.com:443")

        self.assertEqual(len(captured_req), 1)
        self.assertEqual(captured_req[0].get_header("User-agent"), web_inspect.USER_AGENT)
        self.assertEqual(res_200["status"], 200)
        self.assertEqual(res_200["url"], "https://example.com:443")
        self.assertEqual(res_200["final_url"], "https://example.com/home")
        self.assertEqual(res_200["server"], "nginx/1.24.0")
        self.assertEqual(res_200["powered_by"], "PHP/8.2")
        self.assertEqual(
            set(res_200["present_security_headers"].keys()),
            {"Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options"},
        )
        self.assertEqual(
            set(res_200["missing_security_headers"]),
            {"X-Frame-Options", "Referrer-Policy", "Permissions-Policy"},
        )
        self.assertEqual(
            len(res_200["present_security_headers"]) + len(res_200["missing_security_headers"]),
            6,
        )
        self.assertEqual(len(res_200["cookies"]), 2)
        self.assertTrue(res_200["cookies"][0]["httponly"])
        self.assertTrue(res_200["cookies"][0]["secure"])
        self.assertEqual(res_200["cookies"][0]["samesite"], "Strict")
        self.assertFalse(res_200["cookies"][1]["httponly"])
        self.assertFalse(res_200["cookies"][1]["secure"])
        self.assertIsNone(res_200["cookies"][1]["samesite"])
        fake_resp.close.assert_called_once()

        # 2) Mocked HTTPError 403 + tüm 6 güvenlik başlığı + Set-Cookie
        headers_403 = self._make_headers(
            [
                ("Server", "cloudflare"),
                ("Content-Security-Policy", "default-src 'none'"),
                ("Strict-Transport-Security", "max-age=63072000"),
                ("X-Frame-Options", "DENY"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "geolocation=()"),
                ("Set-Cookie", "waf=blocked; HttpOnly; SameSite=Lax"),
            ]
        )
        err_403 = urllib.error.HTTPError(
            "https://example.com/secret",
            403,
            "Forbidden",
            headers_403,
            io.BytesIO(b"Access Denied"),
        )
        with mock.patch("Tools.web_inspect.urllib.request.urlopen", side_effect=err_403):
            res_403 = web_inspect.inspect_http_headers("https://example.com/secret")

        self.assertEqual(res_403["status"], 403)
        self.assertEqual(res_403["server"], "cloudflare")
        self.assertEqual(len(res_403["present_security_headers"]), 6)
        self.assertEqual(res_403["missing_security_headers"], [])
        self.assertEqual(len(res_403["cookies"]), 1)
        self.assertTrue(res_403["cookies"][0]["httponly"])
        self.assertFalse(res_403["cookies"][0]["secure"])
        self.assertEqual(res_403["cookies"][0]["samesite"], "Lax")

    def test_fetch_robots_sitemap_200_truncated_404_and_urlerror(self) -> None:
        robots_body = b"User-agent: *\nDisallow: /super-secret-admin\n"
        robots_headers = self._make_headers([("Content-Type", "text/plain; charset=utf-8")])

        class FakeResp:
            def __init__(self, status: int, body: bytes, headers: Message) -> None:
                self.status = status
                self._buf = io.BytesIO(body)
                self.headers = headers

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self) -> "FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        requested_urls: list[str] = []

        def fake_urlopen_mixed(req, timeout=10):
            url = req.full_url
            requested_urls.append(url)
            if url.endswith("/robots.txt"):
                return FakeResp(200, robots_body, robots_headers)
            raise urllib.error.HTTPError(
                url,
                404,
                "Not Found",
                self._make_headers([("Content-Type", "text/plain")]),
                io.BytesIO(b"not found"),
            )

        with mock.patch("Tools.web_inspect.urllib.request.urlopen", side_effect=fake_urlopen_mixed):
            res = web_inspect.fetch_robots_sitemap("https://example.com/deep/path?x=1", max_bytes=16)

        self.assertEqual(
            requested_urls,
            ["https://example.com/robots.txt", "https://example.com/sitemap.xml"],
        )
        self.assertEqual(res["robots.txt"]["status"], 200)
        self.assertTrue(res["robots.txt"]["truncated"])
        self.assertEqual(len(res["robots.txt"]["content"]), 16)
        self.assertIsNone(res["robots.txt"]["error"])

        self.assertEqual(res["sitemap.xml"]["status"], 404)
        self.assertIn("404", str(res["sitemap.xml"]["error"]))

        # URLError fırlatmadan raporlanmalı
        with mock.patch(
            "Tools.web_inspect.urllib.request.urlopen",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            res_err = web_inspect.fetch_robots_sitemap("http://127.0.0.1:9999")

        for key in ("robots.txt", "sitemap.xml"):
            self.assertIsNone(res_err[key]["status"])
            self.assertEqual(res_err[key]["content"], "")
            self.assertFalse(res_err[key]["truncated"])
            self.assertIn("connection refused", str(res_err[key]["error"]))

        with self.assertRaises(ValueError):
            web_inspect.fetch_robots_sitemap("https://example.com", max_bytes=-1)

    def test_inspect_tls_cert_mocked_ssl_and_socket(self) -> None:
        fake_cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "R3"),)),
            "subjectAltName": (
                ("DNS", "example.com"),
                ("DNS", "www.example.com"),
                ("IP Address", "93.184.216.34"),
            ),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Apr  1 23:59:59 2026 GMT",
        }
        fake_ssock = mock.MagicMock()
        fake_ssock.getpeercert.return_value = fake_cert
        fake_ssock.version.return_value = "TLSv1.3"
        fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_ssock.__enter__.return_value = fake_ssock
        fake_ssock.__exit__.return_value = None

        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_ssock

        fake_raw_sock = mock.MagicMock()
        fake_raw_sock.__enter__.return_value = fake_raw_sock
        fake_raw_sock.__exit__.return_value = None

        with (
            mock.patch.object(ssl, "create_default_context", return_value=fake_ctx) as mock_ctx_fn,
            mock.patch.object(socket, "create_connection", return_value=fake_raw_sock) as mock_conn,
        ):
            info = web_inspect.inspect_tls_cert("https://example.com/login", port=8443, timeout=7)

        mock_ctx_fn.assert_called_once()
        mock_conn.assert_called_once_with(("example.com", 8443), timeout=7)
        fake_ctx.wrap_socket.assert_called_once_with(fake_raw_sock, server_hostname="example.com")
        self.assertEqual(info["host"], "example.com")
        self.assertEqual(info["port"], 8443)
        self.assertEqual(info["subject"], {"commonName": "example.com"})
        self.assertEqual(info["issuer"], {"organizationName": "Let's Encrypt", "commonName": "R3"})
        self.assertEqual(
            info["san"],
            ["example.com", "www.example.com", "IP Address:93.184.216.34"],
        )
        self.assertEqual(info["not_before"], "Jan  1 00:00:00 2026 GMT")
        self.assertEqual(info["not_after"], "Apr  1 23:59:59 2026 GMT")
        self.assertEqual(info["tls_version"], "TLSv1.3")
        self.assertEqual(info["cipher"], "TLS_AES_256_GCM_SHA384 (256 bit)")

        # Geçersiz port veya boş host ValueError vermeli
        for bad_port in (0, 65536, True):
            with self.assertRaises(ValueError):
                web_inspect.inspect_tls_cert("example.com", port=bad_port)
        with self.assertRaises(ValueError):
            web_inspect.inspect_tls_cert("   ")

    def test_web_inspect_run_quit_flow(self) -> None:
        with (
            mock.patch.object(web_inspect, "print_module_header") as mock_header,
            mock.patch("builtins.input", side_effect=["q"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            web_inspect.run()
        mock_header.assert_called_once()


class TestStaticChecks(unittest.TestCase):
    """CTF.py ve Tools/*.py için AST tabanlı statik kontroller."""

    @staticmethod
    def _source_files() -> list[Path]:
        return [BASE_DIR / "CTF.py", *sorted((BASE_DIR / "Tools").glob("*.py"))]

    def test_no_unused_imports(self) -> None:
        unused_report: list[str] = []
        for path in self._source_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom):
                    if node.module == "__future__":
                        continue
                    for alias in node.names:
                        if alias.name != "*":
                            imported.add(alias.asname or alias.name)

            used = {
                node.id
                for node in ast.walk(tree)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            }
            unused = sorted(imported - used)
            if unused:
                unused_report.append(f"{path.name}: {', '.join(unused)}")

        self.assertEqual(unused_report, [], f"Kullanılmayan import tespit edildi: {unused_report}")

    def test_no_real_shell_true_calls(self) -> None:
        violations: list[str] = []
        for path in self._source_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            violations.append(f"{path.name}:{node.lineno}")

        self.assertEqual(violations, [], f"Gerçek shell=True çağrısı tespit edildi: {violations}")

    def test_gitattributes_and_ci_workflow_exist_with_lf(self) -> None:
        gitattributes = BASE_DIR / ".gitattributes"
        ci_workflow = BASE_DIR / ".github" / "workflows" / "ci.yml"
        self.assertTrue(gitattributes.is_file(), ".gitattributes dosyası bulunamadı")
        self.assertTrue(ci_workflow.is_file(), ".github/workflows/ci.yml dosyası bulunamadı")

        gitattr_raw = gitattributes.read_bytes()
        ci_raw = ci_workflow.read_bytes()
        self.assertNotIn(b"\r\n", gitattr_raw, ".gitattributes CRLF içermemeli")
        self.assertNotIn(b"\r\n", ci_raw, "ci.yml CRLF içermemeli")

        gitattr_text = gitattr_raw.decode("utf-8")
        self.assertIn("*.py text eol=lf", gitattr_text)

        ci_text = ci_raw.decode("utf-8")
        self.assertIn("ubuntu-latest", ci_text)
        self.assertIn("windows-latest", ci_text)
        self.assertIn("py_compile", ci_text)
        self.assertIn("unittest", ci_text)
        self.assertIn("discover", ci_text)


if __name__ == "__main__":
    unittest.main()
