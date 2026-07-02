"""
Tests for lib/runner.py
"""

import os
import sys
import subprocess
import unittest
from unittest.mock import MagicMock, patch, call

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.runner import CommandRunner, CommandError


class TestPreviewMode(unittest.TestCase):
    """In preview mode no subprocess should be spawned."""

    def setUp(self):
        self.runner = CommandRunner(preview=True, verbose=False)

    def test_run_returns_none(self):
        with patch("subprocess.run") as mock_run:
            result = self.runner.run(["echo", "hello"])
        self.assertIsNone(result)
        mock_run.assert_not_called()

    def test_preview_label_printed(self, capsys=None):
        with patch("subprocess.run") as mock_run, \
             patch("builtins.print") as mock_print:
            self.runner.run(["semodule", "-i", "splunk.pp"])
        mock_run.assert_not_called()
        # Verify [PREVIEW] appears somewhere in the printed output.
        printed = " ".join(str(c) for c in mock_print.call_args_list)
        self.assertIn("[PREVIEW]", printed)

    def test_multiple_commands_none_executed(self):
        with patch("subprocess.run") as mock_run:
            self.runner.run(["cmd1"])
            self.runner.run(["cmd2"])
            self.runner.run(["cmd3"])
        mock_run.assert_not_called()


class TestNonPreviewMode(unittest.TestCase):
    """In normal mode subprocess.run is called with the exact command."""

    def setUp(self):
        self.runner = CommandRunner(preview=False, verbose=False)

    def _ok_result(self, stdout="", stderr=""):
        r = MagicMock()
        r.returncode = 0
        r.stdout = stdout
        r.stderr = stderr
        return r

    def test_command_forwarded(self):
        with patch("subprocess.run", return_value=self._ok_result()) as mock_run:
            self.runner.run(["semodule", "-i", "splunk.pp"])
        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        self.assertEqual(args[0], ["semodule", "-i", "splunk.pp"])

    def test_string_command_split(self):
        with patch("subprocess.run", return_value=self._ok_result()) as mock_run:
            self.runner.run("semanage fcontext -a -t splunk_t /opt/splunk")
        args, _ = mock_run.call_args
        self.assertIsInstance(args[0], list)

    def test_cwd_forwarded(self):
        with patch("subprocess.run", return_value=self._ok_result()) as mock_run:
            self.runner.run(["make", "-f", "Makefile"], cwd="/tmp/src")
        _, kwargs = mock_run.call_args
        self.assertEqual(kwargs["cwd"], "/tmp/src")

    def test_capture_mode(self):
        with patch("subprocess.run", return_value=self._ok_result(stdout="output")) as mock_run:
            result = self.runner.run(["cmd"], capture=True)
        _, kwargs = mock_run.call_args
        self.assertTrue(kwargs["capture_output"])

    def test_returns_completed_process(self):
        expected = self._ok_result()
        with patch("subprocess.run", return_value=expected):
            result = self.runner.run(["ls"])
        self.assertIs(result, expected)


class TestErrorHandling(unittest.TestCase):
    """Non-zero exit should raise CommandError when check=True."""

    def setUp(self):
        self.runner = CommandRunner(preview=False, verbose=False)

    def _fail_result(self, returncode=1, stderr="some error"):
        r = MagicMock()
        r.returncode = returncode
        r.stdout = ""
        r.stderr = stderr
        return r

    def test_raises_command_error_on_failure(self):
        with patch("subprocess.run", return_value=self._fail_result(returncode=1)):
            with self.assertRaises(CommandError) as ctx:
                self.runner.run(["bad-cmd"])
        self.assertEqual(ctx.exception.returncode, 1)

    def test_command_error_contains_command(self):
        with patch("subprocess.run", return_value=self._fail_result(returncode=2)):
            with self.assertRaises(CommandError) as ctx:
                self.runner.run(["semodule", "-i", "bad.pp"])
        self.assertIn("semodule", str(ctx.exception))

    def test_check_false_does_not_raise(self):
        with patch("subprocess.run", return_value=self._fail_result(returncode=1)):
            # Should not raise
            result = self.runner.run(["cmd"], check=False)
        self.assertEqual(result.returncode, 1)

    def test_command_error_returncode_attribute(self):
        with patch("subprocess.run", return_value=self._fail_result(returncode=3)):
            with self.assertRaises(CommandError) as ctx:
                self.runner.run(["cmd"])
        self.assertEqual(ctx.exception.returncode, 3)


if __name__ == "__main__":
    unittest.main()
