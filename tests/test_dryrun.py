"""
Tests for the ``--dry-run`` preflight validation in install.py.

Each test exercises one preflight check in isolation by mocking the underlying
condition and asserting the correct pass/fail outcome and exit code.
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import install as install_mod
from install import _run_dry_run


_GOOD_ARGS = dict(
    splunk_home="/opt/splunk",
    splunk_db="/opt/splunk/var/lib/splunk",
    rhel_major=8,
    src_dir="/repo",
    policy_dir="/usr/share/selinux/devel",
)


def _patch_all_pass():
    """
    Return a list of patches that make every preflight check succeed.

    Functions imported into install.py via ``from lib.X import func`` must be
    patched at ``install.<func>`` — not at their original module path — because
    the name binding in install.py's namespace is what _run_dry_run calls.
    """
    return [
        patch("os.getuid", return_value=0),
        patch("install.check_selinux_enabled", return_value=(True, "enforcing")),
        patch("install.check_required_tools", return_value=[]),
        patch("os.path.isfile", return_value=True),
        patch("os.access", return_value=True),
        patch("os.path.isdir", return_value=True),
        patch("install.check_module_syntax", return_value=(True, "policy syntax OK")),
    ]


class TestDryRunAllPass(unittest.TestCase):
    def test_returns_true_when_all_pass(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        try:
            result = _run_dry_run(**_GOOD_ARGS)
        finally:
            for p in patches:
                p.stop()
        self.assertTrue(result)


class TestDryRunRootCheck(unittest.TestCase):
    def test_fail_when_not_root(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        # Override getuid to non-root.
        with patch("os.getuid", return_value=1000):
            result = _run_dry_run(**_GOOD_ARGS)
        for p in patches:
            p.stop()
        self.assertFalse(result)

    def test_pass_when_root(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        try:
            result = _run_dry_run(**_GOOD_ARGS)
        finally:
            for p in patches:
                p.stop()
        self.assertTrue(result)


class TestDryRunSelinuxCheck(unittest.TestCase):
    def test_fail_when_selinux_disabled(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        with patch("install.check_selinux_enabled", return_value=(False, "disabled")):
            result = _run_dry_run(**_GOOD_ARGS)
        for p in patches:
            p.stop()
        self.assertFalse(result)

    def test_pass_when_selinux_enforcing(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        try:
            with patch("install.check_selinux_enabled", return_value=(True, "enforcing")):
                result = _run_dry_run(**_GOOD_ARGS)
        finally:
            for p in patches:
                p.stop()
        self.assertTrue(result)

    def test_pass_when_selinux_permissive(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        try:
            with patch("install.check_selinux_enabled", return_value=(True, "permissive")):
                result = _run_dry_run(**_GOOD_ARGS)
        finally:
            for p in patches:
                p.stop()
        self.assertTrue(result)


class TestDryRunMissingTools(unittest.TestCase):
    def test_fail_when_tools_missing(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        with patch("install.check_required_tools", return_value=["semanage", "make"]):
            result = _run_dry_run(**_GOOD_ARGS)
        for p in patches:
            p.stop()
        self.assertFalse(result)

    def test_pass_when_all_tools_present(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        try:
            with patch("install.check_required_tools", return_value=[]):
                result = _run_dry_run(**_GOOD_ARGS)
        finally:
            for p in patches:
                p.stop()
        self.assertTrue(result)


class TestDryRunPolicySyntax(unittest.TestCase):
    def test_fail_when_te_syntax_error(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        with patch(
            "install.check_module_syntax",
            return_value=(False, "syntax error near line 42"),
        ):
            result = _run_dry_run(**_GOOD_ARGS)
        for p in patches:
            p.stop()
        self.assertFalse(result)

    def test_pass_when_syntax_ok(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        try:
            with patch(
                "install.check_module_syntax",
                return_value=(True, "policy syntax OK"),
            ):
                result = _run_dry_run(**_GOOD_ARGS)
        finally:
            for p in patches:
                p.stop()
        self.assertTrue(result)


class TestDryRunPathAccess(unittest.TestCase):
    def test_fail_when_policy_dir_not_writable(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()
        with patch("os.access", return_value=False):
            result = _run_dry_run(**_GOOD_ARGS)
        for p in patches:
            p.stop()
        self.assertFalse(result)

    def test_fail_when_splunk_home_missing(self):
        patches = _patch_all_pass()
        for p in patches:
            p.start()

        def isdir(path):
            return path != "/opt/splunk"

        with patch("os.path.isdir", side_effect=isdir):
            result = _run_dry_run(**_GOOD_ARGS)
        for p in patches:
            p.stop()
        self.assertFalse(result)


class TestDryRunExitCode(unittest.TestCase):
    """main() --dry-run should exit 0 on pass, 1 on fail."""

    def _run_main(self, dry_run_return):
        # All detect functions are imported into install.py's namespace.
        patches = [
            patch("install.get_os_info", return_value={"id": "rhel", "version_id": "8", "id_like": ""}),
            patch("install.is_debian_based", return_value=False),
            patch("install.get_rhel_major", return_value=8),
            patch("install.find_splunk_home", return_value="/opt/splunk"),
            patch("install.get_splunk_db", return_value="/opt/splunk/var/lib/splunk"),
            patch("install.get_selinux_policy_dir", return_value="/usr/share/selinux/devel"),
            patch("install._run_dry_run", return_value=dry_run_return),
        ]
        for p in patches:
            p.start()
        try:
            with self.assertRaises(SystemExit) as ctx:
                install_mod.main(["--dry-run"])
        finally:
            for p in patches:
                p.stop()
        return ctx.exception.code

    def test_exit_0_on_all_pass(self):
        code = self._run_main(dry_run_return=True)
        self.assertEqual(code, 0)

    def test_exit_1_on_any_fail(self):
        code = self._run_main(dry_run_return=False)
        self.assertEqual(code, 1)

    def test_missing_splunk_reaches_preflight(self):
        patches = [
            patch("install.get_os_info", return_value={"id": "rhel", "version_id": "8", "id_like": ""}),
            patch("install.is_debian_based", return_value=False),
            patch("install.get_rhel_major", return_value=8),
            patch("install.find_splunk_home", side_effect=EnvironmentError("missing splunk")),
            patch("install.get_selinux_policy_dir", return_value="/usr/share/selinux/devel"),
            patch("install._run_dry_run", return_value=False),
        ]
        for p in patches:
            p.start()
        try:
            with self.assertRaises(SystemExit) as ctx:
                install_mod.main(["--dry-run"])
            self.assertEqual(ctx.exception.code, 1)
            args, kwargs = install_mod._run_dry_run.call_args
            self.assertIsNone(args[0])
            self.assertEqual(kwargs["splunk_home_error"], "missing splunk")
        finally:
            for p in patches:
                p.stop()


if __name__ == "__main__":
    unittest.main()
