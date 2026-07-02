"""
Tests for lib/policy.py
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch, mock_open, call

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.policy import compile_policy, install_module, set_permissive, check_module_syntax
from lib.runner import CommandRunner, CommandError
from lib.rollback import RollbackManager


def _mock_runner(preview=False):
    runner = MagicMock(spec=CommandRunner)
    runner.preview = preview
    return runner


class TestCompilePolicy(unittest.TestCase):
    """make command must be invoked in src_dir; DISTRO=rhel7 only on RHEL 7."""

    def setUp(self):
        self.runner = _mock_runner()
        self.rollback = RollbackManager()

    def test_rhel7_includes_distro_flag(self):
        with patch("os.path.isfile", return_value=True):
            compile_policy("/src", "/usr/share/selinux/devel", rhel_major=7, runner=self.runner)
        cmd = self.runner.run.call_args[0][0]
        self.assertIn("DISTRO=rhel7", cmd)

    def test_rhel8_no_distro_flag(self):
        with patch("os.path.isfile", return_value=True):
            compile_policy("/src", "/usr/share/selinux/devel", rhel_major=8, runner=self.runner)
        cmd = self.runner.run.call_args[0][0]
        self.assertNotIn("DISTRO=rhel7", " ".join(cmd))

    def test_rhel9_no_distro_flag(self):
        with patch("os.path.isfile", return_value=True):
            compile_policy("/src", "/usr/share/selinux/devel", rhel_major=9, runner=self.runner)
        cmd = self.runner.run.call_args[0][0]
        self.assertNotIn("DISTRO=", " ".join(cmd))

    def test_none_rhel_major_no_distro_flag(self):
        with patch("os.path.isfile", return_value=True):
            compile_policy("/src", "/usr/share/selinux/devel", rhel_major=None, runner=self.runner)
        cmd = self.runner.run.call_args[0][0]
        self.assertNotIn("DISTRO=", " ".join(cmd))

    def test_make_uses_policy_makefile(self):
        with patch("os.path.isfile", return_value=True):
            compile_policy("/src", "/usr/share/selinux/devel", rhel_major=8, runner=self.runner)
        cmd = self.runner.run.call_args[0][0]
        self.assertIn("/usr/share/selinux/devel/Makefile", cmd)

    def test_make_runs_in_src_dir(self):
        with patch("os.path.isfile", return_value=True):
            compile_policy("/src", "/usr/share/selinux/devel", rhel_major=8, runner=self.runner)
        _, kwargs = self.runner.run.call_args
        self.assertEqual(kwargs.get("cwd"), "/src")

    def test_returns_pp_path(self):
        with patch("os.path.isfile", return_value=True):
            result = compile_policy("/src", "/usr/share/selinux/devel", rhel_major=8, runner=self.runner)
        self.assertEqual(result, "/src/splunk.pp")

    def test_raises_if_pp_missing_after_make(self):
        self.runner.preview = False
        with patch("os.path.isfile", return_value=False):
            with self.assertRaises(FileNotFoundError):
                compile_policy("/src", "/usr/share/selinux/devel", rhel_major=8, runner=self.runner)

    def test_preview_skips_isfile_check(self):
        self.runner.preview = True
        # isfile returns False but preview mode should not raise.
        with patch("os.path.isfile", return_value=False):
            result = compile_policy("/src", "/usr/share/selinux/devel", rhel_major=8, runner=self.runner)
        self.assertEqual(result, "/src/splunk.pp")


class TestInstallModule(unittest.TestCase):
    def test_semodule_called(self):
        runner = _mock_runner()
        rollback = RollbackManager()
        install_module("/src/splunk.pp", runner, rollback)
        runner.run.assert_called_once_with(["semodule", "-i", "/src/splunk.pp"])

    def test_rollback_records_semodule_remove(self):
        runner = _mock_runner()
        rollback = RollbackManager()
        install_module("/src/splunk.pp", runner, rollback)
        self.assertEqual(len(rollback), 1)
        # Verify the undo command is semodule -r splunk
        undo_cmd = rollback._stack[0]["cmd"]
        self.assertEqual(undo_cmd, ["semodule", "-r", "splunk"])


class TestSetPermissive(unittest.TestCase):
    def test_semanage_called(self):
        runner = _mock_runner()
        rollback = RollbackManager()
        set_permissive(runner, rollback)
        runner.run.assert_called_once_with(["semanage", "permissive", "-a", "splunk_t"])

    def test_rollback_records_remove_permissive(self):
        runner = _mock_runner()
        rollback = RollbackManager()
        set_permissive(runner, rollback)
        undo_cmd = rollback._stack[0]["cmd"]
        self.assertEqual(undo_cmd, ["semanage", "permissive", "-d", "splunk_t"])


class TestCheckModuleSyntax(unittest.TestCase):
    def _make_runner(self, returncode=0, stderr="", stdout=""):
        runner = MagicMock(spec=CommandRunner)
        runner.preview = False
        result = MagicMock()
        result.returncode = returncode
        result.stderr = stderr
        result.stdout = stdout
        runner.run.return_value = result
        return runner

    def test_pass_on_zero_exit(self):
        runner = self._make_runner(returncode=0)
        with patch("tempfile.TemporaryDirectory") as mock_tmp:
            mock_tmp.return_value.__enter__ = lambda s: "/tmp/fake"
            mock_tmp.return_value.__exit__ = MagicMock(return_value=False)
            passed, msg = check_module_syntax("/path/splunk.te", runner)
        self.assertTrue(passed)

    def test_fail_on_nonzero_exit(self):
        runner = self._make_runner(returncode=1, stderr="syntax error near line 42")
        with patch("tempfile.TemporaryDirectory") as mock_tmp:
            mock_tmp.return_value.__enter__ = lambda s: "/tmp/fake"
            mock_tmp.return_value.__exit__ = MagicMock(return_value=False)
            passed, msg = check_module_syntax("/path/splunk.te", runner)
        self.assertFalse(passed)
        self.assertIn("syntax error", msg)

    def test_preview_mode_returns_pass(self):
        runner = MagicMock(spec=CommandRunner)
        runner.preview = False
        runner.run.return_value = None  # preview runner returns None
        with patch("tempfile.TemporaryDirectory") as mock_tmp:
            mock_tmp.return_value.__enter__ = lambda s: "/tmp/fake"
            mock_tmp.return_value.__exit__ = MagicMock(return_value=False)
            passed, msg = check_module_syntax("/path/splunk.te", runner)
        self.assertTrue(passed)

    def test_policy_dir_uses_makefile(self):
        runner = self._make_runner(returncode=0)
        with patch("tempfile.TemporaryDirectory") as mock_tmp, \
             patch("os.path.exists", return_value=False):
            mock_tmp.return_value.__enter__ = lambda s: "/tmp/fake"
            mock_tmp.return_value.__exit__ = MagicMock(return_value=False)
            passed, _ = check_module_syntax(
                "/path/splunk.te",
                runner,
                policy_dir="/usr/share/selinux/devel",
                rhel_major=8,
            )
        self.assertTrue(passed)
        cmd = runner.run.call_args[0][0]
        self.assertEqual(cmd[:2], ["make", "-f"])
        self.assertIn("/usr/share/selinux/devel/Makefile", cmd)

    def test_policy_dir_rhel7_includes_distro(self):
        runner = self._make_runner(returncode=0)
        with patch("tempfile.TemporaryDirectory") as mock_tmp, \
             patch("os.path.exists", return_value=False):
            mock_tmp.return_value.__enter__ = lambda s: "/tmp/fake"
            mock_tmp.return_value.__exit__ = MagicMock(return_value=False)
            check_module_syntax(
                "/path/splunk.te",
                runner,
                policy_dir="/usr/share/selinux/devel",
                rhel_major=7,
            )
        cmd = runner.run.call_args[0][0]
        self.assertIn("DISTRO=rhel7", cmd)


if __name__ == "__main__":
    unittest.main()
