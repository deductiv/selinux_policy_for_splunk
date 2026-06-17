"""
Environment detection for the Splunk SELinux policy installer.

Provides OS identification, Splunk installation path discovery, SPLUNK_DB
resolution, and SELinux policy development directory location.
"""

import glob
import os
import re

# Candidate Splunk installation paths, checked in order when no explicit path
# is provided.
SPLUNK_CANDIDATE_PATHS = [
    "/opt/splunk",
    "/opt/splunkforwarder",
]

# Python binary names searched under $SPLUNK_HOME/bin/, in preference order.
SPLUNK_PYTHON_BINS = ["python3.9", "python3.7", "python3", "python"]


def get_os_info(os_release_path="/etc/os-release"):
    """
    Parse /etc/os-release and return a dict with lower-cased values for the
    keys ``id``, ``version_id``, and ``id_like``.
    """
    result = {"id": "", "version_id": "", "id_like": ""}
    try:
        with open(os_release_path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip().lower()
                value = value.strip().strip('"').strip("'").lower()
                if key in result:
                    result[key] = value
    except OSError:
        pass
    return result


def is_debian_based(os_info):
    """Return True if the OS is Debian-based (Debian, Ubuntu, Mint, Pop, etc.)."""
    debian_ids = {"debian", "ubuntu", "linuxmint", "pop", "raspbian", "kali"}
    if os_info.get("id", "") in debian_ids:
        return True
    id_like = os_info.get("id_like", "")
    return any(d in id_like.split() for d in ("debian", "ubuntu"))


def get_rhel_major(os_info):
    """
    Return the RHEL / CentOS / Rocky / AlmaLinux major version as an int,
    or None when the OS is not RHEL-family.
    """
    rhel_ids = {
        "rhel", "centos", "rocky", "almalinux", "ol",
        "scientific", "fedora", "redhat",
    }
    os_id = os_info.get("id", "")
    id_like = set(os_info.get("id_like", "").split())
    if os_id not in rhel_ids and not rhel_ids.intersection(id_like):
        return None
    match = re.match(r"^(\d+)", os_info.get("version_id", ""))
    if match:
        return int(match.group(1))
    return None


def find_splunk_home(cli_arg=None):
    """
    Locate the Splunk installation directory.

    Priority:
      1. cli_arg  (value of --splunk-home)
      2. SPLUNK_HOME environment variable
      3. SPLUNK_CANDIDATE_PATHS  (/opt/splunk, /opt/splunkforwarder)

    A valid Splunk home must be a directory that contains ``bin/splunk``.

    Raises:
        EnvironmentError: when no valid installation can be found.
    """
    candidates = []
    if cli_arg:
        candidates.append(cli_arg)
    env_home = os.environ.get("SPLUNK_HOME", "")
    if env_home:
        candidates.append(env_home)
    candidates.extend(SPLUNK_CANDIDATE_PATHS)

    for path in candidates:
        path = path.rstrip("/")
        if os.path.isdir(path) and os.path.isfile(os.path.join(path, "bin", "splunk")):
            return os.path.realpath(path)

    tried = "\n  ".join(candidates) if candidates else "(none)"
    raise EnvironmentError(
        f"Could not find a Splunk installation. Tried:\n  {tried}\n"
        "Use --splunk-home PATH or set the SPLUNK_HOME environment variable."
    )


def find_splunk_python(splunk_home):
    """
    Return the absolute path to Splunk's bundled Python interpreter.

    Raises:
        EnvironmentError: when no Python binary exists under bin/.
    """
    bin_dir = os.path.join(splunk_home, "bin")
    for name in SPLUNK_PYTHON_BINS:
        candidate = os.path.join(bin_dir, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise EnvironmentError(
        f"No Python interpreter found under {bin_dir}. "
        f"Checked: {', '.join(SPLUNK_PYTHON_BINS)}"
    )


def get_splunk_db(splunk_home):
    """
    Return the SPLUNK_DB path.

    Reads $SPLUNK_HOME/etc/splunk-launch.conf looking for a ``SPLUNK_DB=``
    assignment.  Falls back to ``$SPLUNK_HOME/var/lib/splunk`` when the
    variable is absent or the file cannot be read.
    """
    default = os.path.join(splunk_home, "var", "lib", "splunk")
    conf_path = os.path.join(splunk_home, "etc", "splunk-launch.conf")
    try:
        with open(conf_path) as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                if key.strip() == "SPLUNK_DB":
                    value = value.strip()
                    if value:
                        return os.path.realpath(value)
    except OSError:
        pass
    return default


def get_selinux_policy_dir():
    """
    Locate the SELinux policy development directory (the one containing the
    reference-policy Makefile used to compile modules).

    Raises:
        EnvironmentError: when the Makefile cannot be found.
    """
    candidates = [
        "/usr/share/selinux/devel",
        "/usr/share/selinux/targeted/devel",
    ]
    for path in candidates:
        if os.path.isfile(os.path.join(path, "Makefile")):
            return path

    # Fallback: glob for any selinux devel Makefile
    matches = glob.glob("/usr/share/selinux/*/Makefile")
    if matches:
        return os.path.dirname(matches[0])

    raise EnvironmentError(
        "SELinux policy development Makefile not found.\n"
        "Install the required package and try again:\n"
        "  RHEL 7:   yum  install selinux-policy-devel\n"
        "  RHEL 8/9: dnf  install selinux-policy-devel"
    )
