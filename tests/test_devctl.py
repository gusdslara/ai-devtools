"""Unit tests for devctl."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import devctl


class TestProcParsing(unittest.TestCase):
    def test_read_proc_stat_self(self) -> None:
        stat = devctl.read_proc_stat(os.getpid())
        self.assertIsNotNone(stat)
        assert stat is not None
        self.assertEqual(stat["pid"], os.getpid())
        self.assertIn("state", stat)
        self.assertIsInstance(stat["ppid"], int)
        self.assertIsInstance(stat["starttime"], int)

    def test_read_proc_stat_missing_pid(self) -> None:
        self.assertIsNone(devctl.read_proc_stat(999999999))

    def test_read_proc_stat_comm_with_parens_and_spaces(self) -> None:
        fake_stat = "1234 (my (weird) proc) S 100 1234 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55555 0 0\n"
        with mock.patch.object(Path, "read_text", return_value=fake_stat):
            stat = devctl.read_proc_stat(1234)
        self.assertIsNotNone(stat)
        assert stat is not None
        self.assertEqual(stat["comm"], "my (weird) proc")
        self.assertEqual(stat["state"], "S")
        self.assertEqual(stat["ppid"], 100)
        self.assertEqual(stat["starttime"], 55555)

    def test_read_proc_cmdline_and_environ_self(self) -> None:
        cmdline = devctl.read_proc_cmdline(os.getpid())
        self.assertTrue(len(cmdline) >= 1)
        env = devctl.read_proc_environ(os.getpid())
        self.assertIn("PATH", env)


class TestSessionAndProject(unittest.TestCase):
    def test_resolve_project_with_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "my-repo"
            sub = root / "src" / "app"
            sub.mkdir(parents=True)
            (root / ".git").mkdir()
            proj = devctl.resolve_project(sub)
            self.assertEqual(proj["name"], "my-repo")
            self.assertEqual(proj["root"], str(root.resolve()))

    def test_resolve_project_without_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp) / "plain-dir"
            sub.mkdir()
            proj = devctl.resolve_project(sub)
            self.assertEqual(proj["name"], "plain-dir")

    def test_detect_session_agy_claude_shell_orphan_and_cycle(self) -> None:
        # Cycle guard: 10 -> 20 -> 10
        stats = {
            10: {"pid": 10, "comm": "node", "state": "S", "ppid": 20, "pgrp": 10, "session": 10, "starttime": 1},
            20: {"pid": 20, "comm": "node", "state": "S", "ppid": 10, "pgrp": 10, "session": 10, "starttime": 2},
        }
        with (
            mock.patch("devctl.read_proc_stat", side_effect=lambda p: stats.get(p)),
            mock.patch("devctl.read_proc_environ", return_value={}),
            mock.patch("devctl.read_proc_cmdline", return_value=["node"]),
            mock.patch("devctl.read_proc_tty", return_value=None),
        ):
            sess = devctl.detect_session(10)
        self.assertEqual(sess["type"], "orphan")

        # Agy via env
        with (
            mock.patch("devctl.read_proc_stat", side_effect=lambda p: {10: {"pid": 10, "comm": "node", "state": "S", "ppid": 1, "pgrp": 10, "session": 10, "starttime": 1}}.get(p)),
            mock.patch("devctl.read_proc_environ", return_value={"ANTIGRAVITY_CONVERSATION_ID": "abcdef12-3456"}),
            mock.patch("devctl.read_proc_cmdline", return_value=["node"]),
            mock.patch("devctl.read_proc_tty", return_value=None),
        ):
            sess = devctl.detect_session(10)
        self.assertEqual(sess["type"], "agy")
        self.assertEqual(sess["label"], "agy:abcdef12")

        # Claude via env
        with (
            mock.patch("devctl.read_proc_stat", side_effect=lambda p: {10: {"pid": 10, "comm": "node", "state": "S", "ppid": 1, "pgrp": 10, "session": 10, "starttime": 1}}.get(p)),
            mock.patch("devctl.read_proc_environ", return_value={"CLAUDE_SESSION_ID": "11223344-5566"}),
            mock.patch("devctl.read_proc_cmdline", return_value=["node"]),
            mock.patch("devctl.read_proc_tty", return_value=None),
        ):
            sess = devctl.detect_session(10)
        self.assertEqual(sess["type"], "claude")
        self.assertEqual(sess["label"], "claude:11223344")


class TestClassificationAndPorts(unittest.TestCase):
    def test_extract_port_variants(self) -> None:
        self.assertEqual(devctl.extract_port(["vite", "--port", "5173"]), 5173)
        self.assertEqual(devctl.extract_port(["uvicorn", "app:app", "--port=8000"]), 8000)
        self.assertEqual(devctl.extract_port(["python3", "-m", "http.server", "18923"]), 18923)
        self.assertEqual(devctl.extract_port(["node", "server.js"], env={"PORT": "3001"}), 3001)

    def test_extract_port_from_log_tail(self) -> None:
        with tempfile.NamedTemporaryFile("w+", delete=False) as tf:
            tf.write("Booting...\nServing HTTP on 0.0.0.0 port 9090 (http://0.0.0.0:9090/) ...\n")
            path = tf.name
        try:
            self.assertEqual(devctl.extract_port(["python3", "srv.py"], log_path=path), 9090)
        finally:
            os.unlink(path)

    def test_classify_dev_process(self) -> None:
        self.assertEqual(devctl.classify_dev_process("node", ["node", "vite"]), "js")
        self.assertEqual(devctl.classify_dev_process("java", ["java", "-jar", "app.jar"]), "jvm")
        self.assertEqual(devctl.classify_dev_process("python3", ["python3", "-m", "http.server"]), "python")
        self.assertEqual(devctl.classify_dev_process("cargo", ["cargo", "run"]), "rust")
        self.assertEqual(devctl.classify_dev_process("postgres", ["postgres"]), "db")
        self.assertIsNone(devctl.classify_dev_process("bash", ["bash"]))
        self.assertIsNone(devctl.classify_dev_process("python3", ["python3", "/home/.local/bin/devctl", "status"]))


class TestRegistryAndHooks(unittest.TestCase):
    def test_registry_atomic_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"DEVCTL_DATA_DIR": tmp}):
                with devctl.registry_lock():
                    reg = devctl.load_registry_unlocked()
                    reg["processes"]["abc12345"] = {"id": "abc12345", "pid": 123, "name": "test"}
                    devctl.save_registry_unlocked(reg)
                    loaded = devctl.load_registry_unlocked()
                self.assertIn("abc12345", loaded["processes"])

    def test_hook_session_start_empty_and_active(self) -> None:
        buf = io.StringIO()
        with mock.patch("devctl.scan", return_value=[]), mock.patch("sys.stdout", buf):
            rc = devctl.cmd_hook_session_start(mock.MagicMock())
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue()), {})

        fake_proc = {
            "id": "deadbeef",
            "pid": 4242,
            "name": "test-web",
            "port": 18923,
            "project": {"name": "demo"},
            "session": {"label": "agy:1234"},
            "alive": True,
            "cmdline": "python3 -m http.server 18923",
        }
        buf = io.StringIO()
        with mock.patch("devctl.scan", return_value=[fake_proc]), mock.patch("sys.stdout", buf):
            rc = devctl.cmd_hook_session_start(mock.MagicMock())
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertIn("injectSteps", out)
        self.assertIn("test-web", out["injectSteps"][0]["systemMessage"]["systemMessage"])

    def test_hook_pre_tool_decisions(self) -> None:
        # Malformed JSON -> fail open (allow)
        buf = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("{bad json")), mock.patch("sys.stdout", buf):
            rc = devctl.cmd_hook_pre_tool(mock.MagicMock())
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["decision"], "allow")

        # Matching running server -> ask
        fake_proc = {
            "id": "deadbeef",
            "pid": 4242,
            "name": "http.server",
            "port": 18923,
            "project": {"name": "demo"},
            "session": {"label": "agy:1234"},
            "alive": True,
            "cmdline": "python3 -m http.server 18923",
        }
        payload = json.dumps({"toolCall": {"args": {"CommandLine": "python3 -m http.server 18923"}}})
        buf = io.StringIO()
        with (
            mock.patch("devctl.scan", return_value=[fake_proc]),
            mock.patch("sys.stdin", io.StringIO(payload)),
            mock.patch("sys.stdout", buf),
        ):
            rc = devctl.cmd_hook_pre_tool(mock.MagicMock())
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["decision"], "ask")
        self.assertIn("18923", out["reason"])


if __name__ == "__main__":
    unittest.main()
