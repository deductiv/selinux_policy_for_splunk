"""
Dependency checking for the Splunk SELinux policy installer.

Verifies that required external tools are present and provides distro-specific
installation hints when they are missing.
"""

import shutil
import subprocess

# (binary_name, rhel7_package, rhel8+_package)
_REQUIRED_TOOLS = [
    ("make",        "make",                        "make"),
    ("semodule",    "policycoreutils",             "policycoreutils"),
    ("semanage",    "policycoreutils-python",      "policycoreutils-python-utils"),
    ("checkmodule", "policycoreutils",             "policycoreutils"),
    ("checkpolicy", "checkpolicy",                 "checkpolicy"),
    ("restorecon",  "policycoreutils",             "policycoreutils"),
]

# Tools required only when --configure-rbac is used.
_RBAC_TOOLS = [
    ("visudo",      "sudo",                        "sudo"),
]


def check_required_tools(rhel_major=None, include_rbac=False):
    """
    Return a list of binary names that cannot be found on ``$PATH``.

    Args:
        rhel_major:   int (7, 8, 9) or None — used only for install hints
        include_rbac: also check RBAC-specific tools
    """
    tools = _REQUIRED_TOOLS[:]
    if include_rbac:
        tools.extend(_RBAC_TOOLS)
    return [name for name, *_ in tools if shutil.which(name) is None]


def get_install_hint(rhel_major=None, include_rbac=False):
    """
    Return a human-readable package-installation command for the current
    distro family.
    """
    if rhel_major == 7:
        pkg_idx, mgr = 1, "yum"
    else:
        pkg_idx, mgr = 2, "dnf"

    tools = _REQUIRED_TOOLS[:]
    if include_rbac:
        tools.extend(_RBAC_TOOLS)

    seen, packages = set(), []
    for entry in tools:
        pkg = entry[pkg_idx]
        if pkg not in seen:
            seen.add(pkg)
            packages.append(pkg)

    return f"{mgr} install -y {' '.join(packages)}"


def check_selinux_enabled():
    """
    Return ``(enabled, mode)`` where *enabled* is a bool and *mode* is one of
    ``"enforcing"``, ``"permissive"``, or ``"disabled"`` / ``"unknown"``.
    """
    try:
        result = subprocess.run(
            ["getenforce"],
            capture_output=True,
            text=True,
            check=False,
        )
        mode = result.stdout.strip().lower()
        if mode in ("enforcing", "permissive"):
            return True, mode
        return False, mode or "disabled"
    except FileNotFoundError:
        return False, "unknown"
