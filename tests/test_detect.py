"""
Tests for lib/detect.py
"""

import os
import sys
import textwrap
import unittest
from unittest.mock import MagicMock, mock_open, patch

# Ensure the repo root is on sys.path so ``from lib.X import ...`` works when
# the test suite is run from any working directory.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.detect import (
    get_os_info,
    get_rhel_major,
    get_selinux_policy_dir,
    get_splunk_db,
    is_debian_based,
    find_splunk_home,
    find_splunk_python,
    SPLUNK_CANDIDATE_PATHS,
)


class TestGetOsInfo(unittest.TestCase):
    def _parse(self, content):
        with patch("builtins.open", mock_open(read_data=content)):
            return get_os_info()

    def test_rhel7(self):
        result = self._parse(
            'ID="rhel"\nVERSION_ID="7.9"\nID_LIKE="fedora"\n'
        )
        self.assertEqual(result["id"], "rhel")
        self.assertEqual(result["version_id"], "7.9")

    def test_rhel8(self):
        result = self._parse(
            'ID="rhel"\nVERSION_ID="8.6"\nID_LIKE="fedora"\n'
        )
        self.assertEqual(result["version_id"], "8.6")

    def test_rhel9(self):
        result = self._parse(
            'ID="rhel"\nVERSION_ID="9.2"\nID_LIKE="fedora"\n'
        )
        self.assertEqual(result["version_id"], "9.2")

    def test_ubuntu(self):
        result = self._parse(
            'ID=ubuntu\nVERSION_ID="22.04"\nID_LIKE=debian\n'
        )
        self.assertEqual(result["id"], "ubuntu")
        self.assertEqual(result["id_like"], "debian")

    def test_centos_stream(self):
        result = self._parse(
            'ID="centos"\nVERSION_ID="9"\nID_LIKE="rhel fedora"\n'
        )
        self.assertEqual(result["id"], "centos")

    def test_missing_file_returns_empty(self):
        with patch("builtins.open", side_effect=OSError("no file")):
            result = get_os_info()
        self.assertEqual(result, {"id": "", "version_id": "", "id_like": ""})

    def test_comments_and_blank_lines_ignored(self):
        result = self._parse(
            "# comment\n\nID=rocky\nVERSION_ID=9.1\n"
        )
        self.assertEqual(result["id"], "rocky")

    def test_values_lowercased(self):
        result = self._parse('ID="RHEL"\nVERSION_ID="8"\n')
        self.assertEqual(result["id"], "rhel")


class TestIsDebianBased(unittest.TestCase):
    def test_ubuntu_id_like(self):
        self.assertTrue(is_debian_based({"id": "ubuntu", "id_like": "", "version_id": ""}))

    def test_debian_id(self):
        self.assertTrue(is_debian_based({"id": "debian", "id_like": "", "version_id": ""}))

    def test_id_like_debian(self):
        self.assertTrue(is_debian_based({"id": "linuxmint", "id_like": "debian ubuntu", "version_id": ""}))

    def test_rhel_is_false(self):
        self.assertFalse(is_debian_based({"id": "rhel", "id_like": "fedora", "version_id": ""}))

    def test_centos_is_false(self):
        self.assertFalse(is_debian_based({"id": "centos", "id_like": "rhel fedora", "version_id": ""}))

    def test_empty_is_false(self):
        self.assertFalse(is_debian_based({"id": "", "id_like": "", "version_id": ""}))


class TestGetRhelMajor(unittest.TestCase):
    def _info(self, os_id, version_id, id_like=""):
        return {"id": os_id, "version_id": version_id, "id_like": id_like}

    def test_rhel7(self):
        self.assertEqual(get_rhel_major(self._info("rhel", "7.9")), 7)

    def test_rhel8(self):
        self.assertEqual(get_rhel_major(self._info("rhel", "8.6")), 8)

    def test_rhel9(self):
        self.assertEqual(get_rhel_major(self._info("rhel", "9.2")), 9)

    def test_centos_via_id(self):
        self.assertEqual(get_rhel_major(self._info("centos", "7")), 7)

    def test_rocky_via_id(self):
        self.assertEqual(get_rhel_major(self._info("rocky", "9.1")), 9)

    def test_rhel_family_via_id_like(self):
        # e.g. CentOS Stream 9 reports id_like="rhel fedora"
        self.assertEqual(
            get_rhel_major(self._info("centos", "9", id_like="rhel fedora")), 9
        )

    def test_ubuntu_returns_none(self):
        self.assertIsNone(get_rhel_major(self._info("ubuntu", "22.04", "debian")))

    def test_empty_returns_none(self):
        self.assertIsNone(get_rhel_major(self._info("", "", "")))

    def test_no_version_id_returns_none(self):
        self.assertIsNone(get_rhel_major(self._info("rhel", "")))


class TestFindSplunkHome(unittest.TestCase):
    def _exists(self, *valid_dirs):
        """Return side_effect function that approves only the listed dirs."""
        valid = set(valid_dirs)
        def isdir(p):
            return p in valid
        def isfile(p):
            # Simulate bin/splunk existing inside a valid dir.
            return any(p == os.path.join(d, "bin", "splunk") for d in valid)
        return isdir, isfile

    def test_cli_arg_wins(self):
        isdir, isfile = self._exists("/custom/splunk")
        with patch("os.path.isdir", side_effect=isdir), \
             patch("os.path.isfile", side_effect=isfile), \
             patch("os.path.realpath", side_effect=lambda p: p):
            result = find_splunk_home(cli_arg="/custom/splunk")
        self.assertEqual(result, "/custom/splunk")

    def test_env_var_used_when_no_cli_arg(self):
        isdir, isfile = self._exists("/env/splunk")
        with patch("os.path.isdir", side_effect=isdir), \
             patch("os.path.isfile", side_effect=isfile), \
             patch("os.path.realpath", side_effect=lambda p: p), \
             patch.dict(os.environ, {"SPLUNK_HOME": "/env/splunk"}):
            result = find_splunk_home()
        self.assertEqual(result, "/env/splunk")

    def test_candidate_path_fallback(self):
        isdir, isfile = self._exists("/opt/splunk")
        with patch("os.path.isdir", side_effect=isdir), \
             patch("os.path.isfile", side_effect=isfile), \
             patch("os.path.realpath", side_effect=lambda p: p), \
             patch.dict(os.environ, {}, clear=True):
            # Remove SPLUNK_HOME if present
            env = {k: v for k, v in os.environ.items() if k != "SPLUNK_HOME"}
            with patch.dict(os.environ, env, clear=True):
                result = find_splunk_home()
        self.assertEqual(result, "/opt/splunk")

    def test_raises_when_not_found(self):
        with patch("os.path.isdir", return_value=False), \
             patch("os.path.isfile", return_value=False), \
             patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(EnvironmentError):
                find_splunk_home()

    def test_cli_arg_takes_priority_over_env(self):
        isdir, isfile = self._exists("/cli/splunk", "/env/splunk")
        with patch("os.path.isdir", side_effect=isdir), \
             patch("os.path.isfile", side_effect=isfile), \
             patch("os.path.realpath", side_effect=lambda p: p), \
             patch.dict(os.environ, {"SPLUNK_HOME": "/env/splunk"}):
            result = find_splunk_home(cli_arg="/cli/splunk")
        self.assertEqual(result, "/cli/splunk")


class TestGetSplunkDb(unittest.TestCase):
    def test_explicit_splunk_db(self):
        conf = "# comment\nSPLUNK_DB=/data/splunkdb\n"
        with patch("builtins.open", mock_open(read_data=conf)), \
             patch("os.path.realpath", side_effect=lambda p: p):
            result = get_splunk_db("/opt/splunk")
        self.assertEqual(result, "/data/splunkdb")

    def test_default_when_not_set(self):
        conf = "# SPLUNK_DB=/commented/out\nSPLUNK_SERVER_NAME=Splunkd\n"
        with patch("builtins.open", mock_open(read_data=conf)):
            result = get_splunk_db("/opt/splunk")
        self.assertEqual(result, "/opt/splunk/var/lib/splunk")

    def test_default_when_file_missing(self):
        with patch("builtins.open", side_effect=OSError("no file")):
            result = get_splunk_db("/opt/splunk")
        self.assertEqual(result, "/opt/splunk/var/lib/splunk")

    def test_empty_value_uses_default(self):
        conf = "SPLUNK_DB=\n"
        with patch("builtins.open", mock_open(read_data=conf)):
            result = get_splunk_db("/opt/splunk")
        self.assertEqual(result, "/opt/splunk/var/lib/splunk")


class TestGetSelinuxPolicyDir(unittest.TestCase):
    def test_standard_path(self):
        def isfile(p):
            return p == "/usr/share/selinux/devel/Makefile"
        with patch("os.path.isfile", side_effect=isfile), \
             patch("glob.glob", return_value=[]):
            result = get_selinux_policy_dir()
        self.assertEqual(result, "/usr/share/selinux/devel")

    def test_glob_fallback(self):
        with patch("os.path.isfile", return_value=False), \
             patch("glob.glob", return_value=["/usr/share/selinux/targeted/Makefile"]):
            result = get_selinux_policy_dir()
        self.assertEqual(result, "/usr/share/selinux/targeted")

    def test_raises_when_not_found(self):
        with patch("os.path.isfile", return_value=False), \
             patch("glob.glob", return_value=[]):
            with self.assertRaises(EnvironmentError):
                get_selinux_policy_dir()


if __name__ == "__main__":
    unittest.main()
