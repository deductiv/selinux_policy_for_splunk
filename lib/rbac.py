"""
RBAC configuration for the Splunk SELinux admin role.

Implements the steps documented in the README's Role-based Access Controls
section, making them repeatable and rollback-safe.
"""

import os
import re

STAFF_U_CONTEXT_FILE = "/etc/selinux/targeted/contexts/users/staff_u"
DEFAULT_TYPE_FILE = "/etc/selinux/targeted/contexts/default_type"
SUDOERS_FILE = "/etc/sudoers.d/splunk_rbac"

# Context file content maps login types to their allowed user/role/level
# combinations.  The splunkadm_r:splunkadm_t transition via sudo is on the
# staff_sudo_t line.
_STAFF_U_CONTEXT = """\
system_r:local_login_t:s0 staff_r:staff_t:s0 sysadm_r:sysadm_t:s0
system_r:remote_login_t:s0 staff_r:staff_t:s0
system_r:sshd_t:s0 staff_r:staff_t:s0 sysadm_r:sysadm_t:s0
system_r:crond_t:s0 staff_r:staff_t:s0
system_r:xdm_t:s0 staff_r:staff_t:s0
staff_r:staff_su_t:s0 staff_r:staff_t:s0
staff_r:staff_sudo_t:s0 staff_r:staff_t:s0 splunkadm_r:splunkadm_t:s0
system_r:initrc_su_t:s0 staff_r:staff_t:s0
staff_r:staff_t:s0 staff_r:staff_t:s0
sysadm_r:sysadm_su_t:s0 sysadm_r:sysadm_t:s0
sysadm_r:sysadm_sudo_t:s0 sysadm_r:sysadm_t:s0
"""

_DEFAULT_TYPE_LINE = "splunkadm_r:splunkadm_t"


def configure_rbac(group_name, runner, rollback_mgr):
    """
    Configure SELinux RBAC so that members of *group_name* can transition to
    the ``splunkadm_r`` role via sudo.

    Steps performed:
      1. Map the group to the ``staff_u`` SELinux user via ``semanage login``.
      2. Extend ``staff_u``'s allowed roles to include ``splunkadm_r``.
      3. Write the ``staff_u`` context transition file.
      4. Append the ``splunkadm_r:splunkadm_t`` default-type line.
      5. Write ``/etc/sudoers.d/splunk_rbac`` and validate it with visudo.
      6. Run ``restorecon -RFv /home`` to re-label home directories.

    Args:
        group_name:  POSIX group name (without a leading ``%``).
        runner:      :class:`~lib.runner.CommandRunner` instance.
        rollback_mgr: :class:`~lib.rollback.RollbackManager` instance.
    """
    group_ref = f"%{group_name}"

    # 1. Map group → staff_u
    runner.run(["semanage", "login", "-a", "-s", "staff_u", group_ref])
    rollback_mgr.record(
        ["semanage", "login", "-d", group_ref],
        f"Remove semanage login mapping for {group_ref}",
    )

    # 2. Extend staff_u roles
    runner.run([
        "semanage", "user", "-m",
        "-r", "s0",
        "-R", "staff_r splunkadm_r system_r",
        "staff_u",
    ])
    # semanage user -m doesn't have a simple inverse; we record a best-effort
    # reset to the common default set of roles.
    rollback_mgr.record(
        ["semanage", "user", "-m", "-R", "staff_r system_r", "staff_u"],
        "Reset staff_u roles to default (staff_r system_r)",
    )

    # 3. Write staff_u context file
    _write_file_with_rollback(
        STAFF_U_CONTEXT_FILE,
        _STAFF_U_CONTEXT,
        runner,
        rollback_mgr,
    )

    # 4. Append default-type line if not already present
    _append_line_with_rollback(
        DEFAULT_TYPE_FILE,
        _DEFAULT_TYPE_LINE,
        runner,
        rollback_mgr,
    )

    # 5. Write and validate sudoers fragment
    sudoers_content = (
        f"# Splunk RBAC — managed by splunk selinux policy installer\n"
        f"%{group_name} ALL=(ALL) TYPE=splunkadm_t ROLE=splunkadm_r ALL\n"
    )
    _write_file_with_rollback(SUDOERS_FILE, sudoers_content, runner, rollback_mgr)
    runner.run(["visudo", "-c", "-f", SUDOERS_FILE])

    # 6. Re-label home directories
    runner.run(["restorecon", "-RFv", "/home"])


# ── helpers ────────────────────────────────────────────────────────────────

def _write_file_with_rollback(path, content, runner, rollback_mgr):
    """Write *content* to *path*, registering an appropriate undo action."""
    existed = os.path.isfile(path)
    backup = path + ".bak_selinux_installer"

    if runner.preview:
        print(f"[PREVIEW] write {path}", flush=True)
    else:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if existed:
            import shutil
            shutil.copy2(path, backup)
        with open(path, "w") as fh:
            fh.write(content)

    if existed:
        rollback_mgr.record(
            ["sh", "-c", f"mv '{backup}' '{path}'"],
            f"Restore original {path}",
        )
    else:
        rollback_mgr.record(
            ["rm", "-f", path],
            f"Remove {path}",
        )


def _append_line_with_rollback(path, line, runner, rollback_mgr):
    """Append *line* to *path* if not already present; register undo."""
    if runner.preview:
        print(f"[PREVIEW] append '{line}' to {path}", flush=True)
        return

    try:
        with open(path) as fh:
            existing = fh.read()
    except FileNotFoundError:
        existing = ""

    if line in existing:
        return  # idempotent — nothing to do

    with open(path, "a") as fh:
        fh.write(f"\n{line}\n")

    # Rollback: remove the appended line using sed.  The line contains only
    # alphanumeric chars and ':' so no special sed escaping is needed.
    escaped = re.escape(line).replace("/", r"\/")
    rollback_mgr.record(
        ["sed", "-i", f"/{escaped}/d", path],
        f"Remove appended line '{line}' from {path}",
    )
