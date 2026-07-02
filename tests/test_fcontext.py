"""
Tests for lib/fcontext.py
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, call, patch

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.fcontext import build_fcontext_rules, apply_fcontext_rules, run_restorecon, add_extra_fcontext, discover_volume_paths, configure_restorecon_dropin
from lib.runner import CommandRunner
from lib.rollback import RollbackManager


def _mock_runner(preview=False):
    runner = MagicMock(spec=CommandRunner)
    runner.preview = preview
    return runner


class TestBuildFcontextRules(unittest.TestCase):
    """Verify the correct set of (regex, type) rules is produced."""

    _HOME = "/opt/splunk"
    _DEFAULT_DB = "/opt/splunk/var/lib/splunk"

    def test_default_paths_produce_four_rules(self):
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(self._HOME, self._DEFAULT_DB)
        self.assertEqual(len(rules), 4)

    def test_bin_mapped_to_exec_t(self):
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(self._HOME, self._DEFAULT_DB)
        bin_rule = next((r for r in rules if "bin" in r[0] and r[1] == "splunk_exec_t"), None)
        self.assertIsNotNone(bin_rule)

    def test_lib_mapped_to_splunk_t(self):
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(self._HOME, self._DEFAULT_DB)
        lib_rule = next((r for r in rules if "/lib" in r[0] and r[1] == "splunk_t"), None)
        self.assertIsNotNone(lib_rule)

    def test_catchall_is_rw_t_and_last(self):
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(self._HOME, self._DEFAULT_DB)
        last_regex, last_type = rules[-1]
        self.assertEqual(last_type, "splunk_rw_t")
        # The catch-all must not contain /bin, /lib, or /openssl
        self.assertNotIn("/bin", last_regex)
        self.assertNotIn("/lib", last_regex)
        self.assertNotIn("/openssl", last_regex)

    def test_custom_splunk_home(self):
        home = "/data/splunk_enterprise"
        db = "/data/splunk_enterprise/var/lib/splunk"
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(home, db)
        for regex, _ in rules:
            # Every rule must reference the custom home, not /opt/splunk.
            self.assertIn("data", regex)

    def test_custom_splunk_db_adds_extra_rule(self):
        home = "/opt/splunk"
        custom_db = "/data/splunkdb"
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(home, custom_db)
        # Should have the standard 4 rules plus 1 extra for custom DB.
        self.assertEqual(len(rules), 5)
        db_rule = next((r for r in rules if "splunkdb" in r[0]), None)
        self.assertIsNotNone(db_rule)
        self.assertEqual(db_rule[1], "splunk_rw_t")

    def test_default_db_does_not_add_extra_rule(self):
        home = "/opt/splunk"
        default_db = "/opt/splunk/var/lib/splunk"
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(home, default_db)
        self.assertEqual(len(rules), 4)

    def test_openssl_mapped_to_splunk_t(self):
        with patch("os.path.realpath", side_effect=lambda p: p):
            rules = build_fcontext_rules(self._HOME, self._DEFAULT_DB)
        ssl_rule = next((r for r in rules if "openssl" in r[0] and r[1] == "splunk_t"), None)
        self.assertIsNotNone(ssl_rule)


class TestApplyFcontextRules(unittest.TestCase):
    """semanage fcontext -a must be called once per rule; rollback records -d."""

    def test_semanage_called_for_each_rule(self):
        rules = [
            ("/opt/splunk/bin(/.*)?", "splunk_exec_t"),
            ("/opt/splunk(/.*)?",     "splunk_rw_t"),
        ]
        runner = _mock_runner()
        rollback = RollbackManager()
        apply_fcontext_rules(rules, runner, rollback)
        self.assertEqual(runner.run.call_count, 2)

    def test_semanage_command_structure(self):
        rules = [("/opt/splunk(/.*)?", "splunk_rw_t")]
        runner = _mock_runner()
        rollback = RollbackManager()
        apply_fcontext_rules(rules, runner, rollback)
        cmd = runner.run.call_args[0][0]
        self.assertEqual(cmd[0], "semanage")
        self.assertIn("fcontext", cmd)
        self.assertIn("-a", cmd)
        self.assertIn("splunk_rw_t", cmd)

    def test_rollback_records_delete_for_each_rule(self):
        rules = [
            ("/opt/splunk/bin(/.*)?", "splunk_exec_t"),
            ("/opt/splunk(/.*)?",     "splunk_rw_t"),
        ]
        runner = _mock_runner()
        rollback = RollbackManager()
        apply_fcontext_rules(rules, runner, rollback)
        self.assertEqual(len(rollback), 2)
        for entry in rollback._stack:
            cmd = entry["cmd"]
            self.assertIn("-d", cmd)
            self.assertEqual(cmd[0], "semanage")

    def test_rollback_contains_path_regex(self):
        path_regex = "/opt/splunk(/.*)?"
        rules = [(path_regex, "splunk_rw_t")]
        runner = _mock_runner()
        rollback = RollbackManager()
        apply_fcontext_rules(rules, runner, rollback)
        undo_cmd = rollback._stack[0]["cmd"]
        self.assertIn(path_regex, undo_cmd)


class TestAddExtraFcontext(unittest.TestCase):
    def test_extra_path_regex_has_no_trailing_quote(self):
        runner = _mock_runner()
        rollback = RollbackManager()
        add_extra_fcontext("/data/hot", runner, rollback)
        cmd = runner.run.call_args_list[0][0][0]
        self.assertIn("/data/hot(/.*)?", cmd)
        self.assertNotIn("/data/hot(/.*)?'", cmd)


class TestRunRestorecon(unittest.TestCase):
    def test_restorecon_called_on_splunk_home(self):
        runner = _mock_runner()
        with patch("os.path.realpath", side_effect=lambda p: p), \
             patch("os.path.isdir", return_value=True):
            run_restorecon("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        cmds = [c[0][0] for c in runner.run.call_args_list]
        self.assertTrue(any("/opt/splunk" in " ".join(cmd) for cmd in cmds))

    def test_extra_restorecon_for_custom_db(self):
        runner = _mock_runner()
        with patch("os.path.realpath", side_effect=lambda p: p), \
             patch("os.path.isdir", return_value=True):
            run_restorecon("/opt/splunk", "/data/splunkdb", runner)
        # Should have been called twice: once for home, once for db.
        self.assertEqual(runner.run.call_count, 2)
        all_args = " ".join(
            " ".join(c[0][0]) for c in runner.run.call_args_list
        )
        self.assertIn("/data/splunkdb", all_args)

    def test_no_extra_restorecon_for_default_db(self):
        runner = _mock_runner()
        with patch("os.path.realpath", side_effect=lambda p: p), \
             patch("os.path.isdir", return_value=True):
            run_restorecon("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(runner.run.call_count, 1)


class TestDiscoverVolumePaths(unittest.TestCase):
    """Verify discovery, filtering, and dedup of custom volume paths."""

    def _mock_result(self, stdout="", returncode=0):
        r = MagicMock()
        r.stdout = stdout
        r.returncode = returncode
        return r

    def _runner(self, result=None, preview=False):
        r = MagicMock(spec=CommandRunner)
        r.preview = preview
        if result is not None:
            r.run.return_value = result
        return r

    def test_empty_when_btool_not_found(self):
        runner = self._runner()
        runner.preview = False
        with patch("os.path.isfile", return_value=False):
            result = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(result, [])

    def test_parses_cold_path(self):
        stdout = "coldPath = /data/cold_volume\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, ["/data/cold_volume"])

    def test_parses_hot_path(self):
        stdout = "hotPath = /data/hot_volume\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, ["/data/hot_volume"])

    def test_parses_volume_path(self):
        stdout = "[volume:cold]\npath = /data/cold_volume\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, ["/data/cold_volume"])

    def test_filters_out_splunk_db_literal(self):
        stdout = "coldPath = $SPLUNK_DB\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=False), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])

    def test_filters_out_expanded_splunk_db(self):
        stdout = "coldPath = /opt/splunk/var/lib/splunk\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])

    def test_filters_out_custom_splunk_db_path(self):
        stdout = "coldPath = /data/mydb\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths(
                "/opt/splunk", "/data/mydb", runner
            )
        self.assertEqual(paths, [])

    def test_filters_out_sub_path_lines(self):
        stdout = "coldPath.xxx = /data/ignored\n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])

    def test_deduplicates_identical_paths(self):
        stdout = (
            "coldPath = /data/volume\n"
            "hotPath = /data/volume\n"
        )
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, ["/data/volume"])  # single entry

    def test_preview_mode_returns_empty(self):
        runner = self._runner(preview=True)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])

    def test_returns_sorted_paths(self):
        stdout = (
            "coldPath = /data/z_volume\n"
            "hotPath = /data/a_volume\n"
        )
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, ["/data/a_volume", "/data/z_volume"])

    def test_btool_failure_returns_empty(self):
        result = self._mock_result(stdout="", returncode=1)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])

    def test_empty_line_returns_empty(self):
        result = self._mock_result(stdout="")
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])

    def test_ignores_irrelevant_lines(self):
        stdout = (
            "someOtherSetting = /data/whatever\n"
            "coldPath = /data/real_volume\n"
        )
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, ["/data/real_volume"])

    def test_filters_out_blank_value(self):
        stdout = "coldPath = \n"
        result = self._mock_result(stdout=stdout)
        runner = self._runner(result)
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True), \
             patch("os.path.exists", return_value=True), \
             patch("os.path.realpath", side_effect=lambda p: p):
            paths = discover_volume_paths("/opt/splunk", "/opt/splunk/var/lib/splunk", runner)
        self.assertEqual(paths, [])


class TestConfigureRestoreconDropin(unittest.TestCase):
    """Verify systemd drop-in detection, idempotency, and application."""

    def _mock_runner(self, preview=False):
        runner = MagicMock(spec=CommandRunner)
        runner.preview = preview
        return runner

    def _ok_result(self, stdout="", returncode=0):
        r = MagicMock()
        r.stdout = stdout
        r.returncode = returncode
        return r

    def test_skips_when_service_not_found(self):
        runner = self._mock_runner()
        rollback = RollbackManager()
        result = self._ok_result(stdout="0 loaded units", returncode=0)
        runner.run.return_value = result
        with patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True):
            ok = configure_restorecon_dropin("/opt/splunk", runner, rollback)
        self.assertFalse(ok)
        # Only the list-units check was made
        self.assertEqual(runner.run.call_count, 1)

    def test_skips_when_list_units_fails(self):
        runner = self._mock_runner()
        rollback = RollbackManager()
        result = self._ok_result(stdout="", returncode=1)
        runner.run.return_value = result
        ok = configure_restorecon_dropin("/opt/splunk", runner, rollback)
        self.assertFalse(ok)

    def test_returns_true_when_restorecon_already_set(self):
        runner = self._mock_runner()
        rollback = RollbackManager()
        # First call: list-units succeeds
        # Second call: show ExecStartPre, one line has restorecon
        def side_effect(cmd, **kw):
            if "list-units" in cmd:
                return self._ok_result(stdout="1 loaded units")
            if "-P" in cmd or "ExecStartPre" in cmd:
                return self._ok_result(stdout="/sbin/restorecon -R /opt/splunk\n")
            return self._ok_result()
        runner.run.side_effect = side_effect
        ok = configure_restorecon_dropin("/opt/splunk", runner, rollback)
        self.assertTrue(ok)
        # Should not have attempted to apply the drop-in
        edit_calls = [c for c in runner.run.call_args_list
                      if "edit" in c[0][0]]
        self.assertEqual(edit_calls, [])

    def test_preview_returns_false(self):
        runner = self._mock_runner(preview=True)
        rollback = RollbackManager()
        ok = configure_restorecon_dropin("/opt/splunk", runner, rollback)
        self.assertFalse(ok)

    def test_applies_dropin_when_not_configured(self):
        runner = self._mock_runner()
        rollback = RollbackManager()

        def side_effect(cmd, **kw):
            if "list-units" in cmd:
                return self._ok_result(stdout="1 loaded units")
            if "-P" in cmd or "ExecStartPre" in cmd:
                return self._ok_result(stdout="")  # no ExecStartPre
            if "edit" in cmd and "--stdin" in cmd:
                return self._ok_result()
            return self._ok_result()
        runner.run.side_effect = side_effect

        with patch("lib.fcontext._check_systemctl_stdin_flag", return_value=True):
            ok = configure_restorecon_dropin("/opt/splunk", runner, rollback)
        self.assertTrue(ok)
        # Should have called systemctl edit with --stdin
        edit_calls = [c for c in runner.run.call_args_list
                      if "edit" in c[0][0] and "--stdin" in c[0][0]]
        self.assertEqual(len(edit_calls), 1)
        self.assertIn("selinux-restorecon", str(edit_calls[0][0][0]))

    def test_applies_dropin_via_shell_fallback(self):
        runner = self._mock_runner()
        rollback = RollbackManager()

        def side_effect(cmd, **kw):
            if "list-units" in cmd:
                return self._ok_result(stdout="1 loaded units")
            if "-P" in cmd or "ExecStartPre" in cmd:
                return self._ok_result(stdout="")  # no ExecStartPre
            return self._ok_result()
        runner.run.side_effect = side_effect

        with patch("lib.fcontext._check_systemctl_stdin_flag", return_value=False):
            ok = configure_restorecon_dropin("/opt/splunk", runner, rollback)
        self.assertTrue(ok)
        # Should have called mkdir + sh -c (shell fallback)
        mkdir_calls = [c for c in runner.run.call_args_list
                       if "mkdir" in c[0][0]]
        self.assertEqual(len(mkdir_calls), 1)

    def test_rollback_registered_for_dropin_file_only(self):
        runner = self._mock_runner()
        rollback = RollbackManager()

        def side_effect(cmd, **kw):
            if "list-units" in cmd:
                return self._ok_result(stdout="1 loaded units")
            if "-P" in cmd or "ExecStartPre" in cmd:
                return self._ok_result(stdout="")
            return self._ok_result()
        runner.run.side_effect = side_effect

        with patch("lib.fcontext._check_systemctl_stdin_flag", return_value=True):
            configure_restorecon_dropin("/opt/splunk", runner, rollback)
        undo_cmds = [e["cmd"] for e in rollback._stack]
        self.assertIn(
            ["rm", "-f", "/etc/systemd/system/Splunkd.service.d/selinux-restorecon.conf"],
            undo_cmds,
        )
        self.assertFalse(any("revert" in cmd for cmd in undo_cmds))


if __name__ == "__main__":
    unittest.main()
