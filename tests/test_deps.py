"""
Tests for lib/deps.py
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.deps import check_required_tools, get_install_hint, check_selinux_enabled


class TestCheckRequiredTools(unittest.TestCase):
    def test_all_present_returns_empty(self):
        with patch("shutil.which", return_value="/usr/bin/something"):
            missing = check_required_tools()
        self.assertEqual(missing, [])

    def test_missing_tools_listed(self):
        def which(name):
            return None if name in ("semanage", "checkmodule") else "/bin/fake"
        with patch("shutil.which", side_effect=which):
            missing = check_required_tools()
        self.assertIn("semanage", missing)
        self.assertIn("checkmodule", missing)

    def test_all_missing(self):
        with patch("shutil.which", return_value=None):
            missing = check_required_tools()
        self.assertGreater(len(missing), 0)

    def test_rbac_tools_included_when_flag_set(self):
        # visudo is only checked when include_rbac=True
        saw_visudo = []
        original_which = __builtins__  # keep reference

        def which(name):
            if name == "visudo":
                saw_visudo.append(name)
            return None  # all missing
        with patch("shutil.which", side_effect=which):
            check_required_tools(include_rbac=True)
        self.assertIn("visudo", saw_visudo)

    def test_rbac_tools_excluded_by_default(self):
        saw_visudo = []

        def which(name):
            if name == "visudo":
                saw_visudo.append(name)
            return "/bin/fake"
        with patch("shutil.which", side_effect=which):
            check_required_tools(include_rbac=False)
        self.assertEqual(saw_visudo, [])


class TestGetInstallHint(unittest.TestCase):
    def test_rhel7_uses_yum(self):
        hint = get_install_hint(rhel_major=7)
        self.assertTrue(hint.startswith("yum"))

    def test_rhel8_uses_dnf(self):
        hint = get_install_hint(rhel_major=8)
        self.assertTrue(hint.startswith("dnf"))

    def test_rhel9_uses_dnf(self):
        hint = get_install_hint(rhel_major=9)
        self.assertTrue(hint.startswith("dnf"))

    def test_none_major_uses_dnf(self):
        hint = get_install_hint(rhel_major=None)
        self.assertTrue(hint.startswith("dnf"))

    def test_rhel7_includes_python_package(self):
        hint = get_install_hint(rhel_major=7)
        self.assertIn("policycoreutils-python", hint)
        # Must not include the RHEL8+ package name
        self.assertNotIn("policycoreutils-python-utils", hint)

    def test_rhel8_includes_python_utils_package(self):
        hint = get_install_hint(rhel_major=8)
        self.assertIn("policycoreutils-python-utils", hint)

    def test_no_duplicate_packages(self):
        hint = get_install_hint(rhel_major=8)
        packages = hint.split()[2:]  # skip "dnf install -y"
        self.assertEqual(len(packages), len(set(packages)))

    def test_rbac_includes_sudo(self):
        hint = get_install_hint(rhel_major=8, include_rbac=True)
        self.assertIn("sudo", hint)


class TestCheckSelinuxEnabled(unittest.TestCase):
    def _run(self, stdout, side_effect=None):
        result = MagicMock()
        result.stdout = stdout
        result.returncode = 0
        with patch("subprocess.run", return_value=result, side_effect=side_effect):
            return check_selinux_enabled()

    def test_enforcing_is_enabled(self):
        enabled, mode = self._run("Enforcing\n")
        self.assertTrue(enabled)
        self.assertEqual(mode, "enforcing")

    def test_permissive_is_enabled(self):
        enabled, mode = self._run("Permissive\n")
        self.assertTrue(enabled)
        self.assertEqual(mode, "permissive")

    def test_disabled_is_not_enabled(self):
        enabled, mode = self._run("Disabled\n")
        self.assertFalse(enabled)

    def test_missing_getenforce_returns_false(self):
        enabled, mode = self._run("", side_effect=FileNotFoundError)
        self.assertFalse(enabled)
        self.assertEqual(mode, "unknown")


if __name__ == "__main__":
    unittest.main()
