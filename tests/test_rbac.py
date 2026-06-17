"""
Tests for lib/rbac.py
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, call, mock_open, patch

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.rbac import configure_rbac, SUDOERS_FILE, STAFF_U_CONTEXT_FILE
from lib.runner import CommandRunner
from lib.rollback import RollbackManager


def _mock_runner(preview=False):
    runner = MagicMock(spec=CommandRunner)
    runner.preview = preview
    return runner


class TestConfigureRBAC(unittest.TestCase):
    """
    configure_rbac() must issue the correct semanage commands and write
    the expected files.
    """

    def _run(self, group="splunk_admins", preview=False):
        runner = _mock_runner(preview=preview)
        rollback = RollbackManager()
        with patch("os.path.isfile", return_value=False), \
             patch("os.makedirs"), \
             patch("builtins.open", mock_open(read_data="")):
            configure_rbac(group, runner, rollback)
        return runner, rollback

    # ── semanage login ──────────────────────────────────────────────────
    def test_semanage_login_called(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        login_cmd = next(
            (c for c in cmds if c[:3] == ["semanage", "login", "-a"]), None
        )
        self.assertIsNotNone(login_cmd)
        self.assertIn("%splunk_admins", login_cmd)

    def test_semanage_login_uses_staff_u(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        login_cmd = next(c for c in cmds if c[:3] == ["semanage", "login", "-a"])
        self.assertIn("staff_u", login_cmd)

    # ── semanage user ───────────────────────────────────────────────────
    def test_semanage_user_modify_called(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        user_cmd = next(
            (c for c in cmds if c[:3] == ["semanage", "user", "-m"]), None
        )
        self.assertIsNotNone(user_cmd)

    def test_semanage_user_includes_splunkadm_role(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        user_cmd = next(c for c in cmds if c[:3] == ["semanage", "user", "-m"])
        roles_arg = " ".join(user_cmd)
        self.assertIn("splunkadm_r", roles_arg)

    # ── visudo validation ───────────────────────────────────────────────
    def test_visudo_called(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        visudo_cmd = next((c for c in cmds if c[0] == "visudo"), None)
        self.assertIsNotNone(visudo_cmd)

    def test_visudo_validates_sudoers_file(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        visudo_cmd = next(c for c in cmds if c[0] == "visudo")
        self.assertIn(SUDOERS_FILE, visudo_cmd)

    # ── restorecon ─────────────────────────────────────────────────────
    def test_restorecon_home_called(self):
        runner, _ = self._run()
        cmds = [c[0][0] for c in runner.run.call_args_list]
        rc_cmd = next((c for c in cmds if c[0] == "restorecon"), None)
        self.assertIsNotNone(rc_cmd)
        self.assertIn("/home", rc_cmd)

    # ── rollback ────────────────────────────────────────────────────────
    def test_rollback_records_login_delete(self):
        _, rollback = self._run()
        undo_cmds = [e["cmd"] for e in rollback._stack]
        login_undo = next(
            (c for c in undo_cmds if c[:3] == ["semanage", "login", "-d"]), None
        )
        self.assertIsNotNone(login_undo)
        self.assertIn("%splunk_admins", login_undo)

    # ── group name propagation ─────────────────────────────────────────
    def test_group_name_in_sudoers_content(self):
        written_data = []
        m = mock_open(read_data="")
        original_write = m.return_value.write
        m.return_value.write.side_effect = lambda d: written_data.append(d)

        runner = _mock_runner()
        rollback = RollbackManager()
        with patch("os.path.isfile", return_value=False), \
             patch("os.makedirs"), \
             patch("builtins.open", m):
            configure_rbac("mygroup", runner, rollback)

        all_written = "".join(written_data)
        self.assertIn("mygroup", all_written)

    # ── preview mode ────────────────────────────────────────────────────
    def test_preview_mode_does_not_write_files(self):
        runner = _mock_runner(preview=True)
        rollback = RollbackManager()
        with patch("builtins.open") as mock_open_fn, \
             patch("os.path.isfile", return_value=False), \
             patch("os.makedirs"):
            configure_rbac("grp", runner, rollback)
        # In preview mode no file should be opened for writing.
        write_calls = [
            c for c in mock_open_fn.call_args_list
            if len(c[0]) > 1 and "w" in str(c[0][1])
        ]
        self.assertEqual(write_calls, [])


if __name__ == "__main__":
    unittest.main()
