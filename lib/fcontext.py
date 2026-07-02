"""
SELinux file context management via ``semanage fcontext`` and ``restorecon``.

The compiled ``.fc`` file contains static ``/opt/splunk`` defaults.  This
module applies ``semanage fcontext`` rules for the *actual* detected paths
(which may differ from ``/opt/splunk``) so that labels are always correct
regardless of where Splunk is installed or where SPLUNK_DB points.
"""

import os
import re


_SYSTEMD_DROPIN_DIR = "/etc/systemd/system/Splunkd.service.d"
_SYSTEMD_DROPIN_FILE = f"{_SYSTEMD_DROPIN_DIR}/selinux-restorecon.conf"


def _path_regex(path):
    """Return a semanage fcontext regex for *path* and all descendants."""
    return re.escape(path.rstrip("/")) + "(/.*)?"


def build_fcontext_rules(splunk_home, splunk_db):
    """
    Build the ordered list of ``(path_regex, selinux_type)`` tuples that
    should be registered with ``semanage fcontext``.

    Rules are ordered from most-specific to least-specific; the catch-all
    ``splunk_rw_t`` rule must be last so that more-specific labels take
    precedence.

    An extra ``splunk_rw_t`` rule for *splunk_db* is only added when it
    falls outside of *splunk_home* (i.e. a custom ``SPLUNK_DB`` path).

    Args:
        splunk_home: Absolute path to the Splunk installation directory.
        splunk_db:   Absolute path to the SPLUNK_DB data directory.

    Returns:
        list of ``(regex_str, type_label)`` tuples.
    """
    home = re.escape(splunk_home.rstrip("/"))
    rules = [
        (f"{home}/bin(/.*)?",     "splunk_exec_t"),
        (f"{home}/lib(/.*)?",     "splunk_t"),
        (f"{home}/openssl(/.*)?", "splunk_t"),
        (f"{home}(/.*)?",         "splunk_rw_t"),   # catch-all — must be last
    ]

    # Only add a separate SPLUNK_DB rule when it is not already under SPLUNK_HOME.
    default_db = os.path.join(splunk_home, "var", "lib", "splunk")
    if os.path.realpath(splunk_db) != os.path.realpath(default_db):
        rules.append((_path_regex(splunk_db), "splunk_rw_t"))

    return rules


def apply_fcontext_rules(rules, runner, rollback_mgr):
    """
    Register each ``(path_regex, type)`` pair with ``semanage fcontext -a``.

    Each successful registration records a ``semanage fcontext -d`` undo
    action with the rollback manager.

    Args:
        rules:        Output of :func:`build_fcontext_rules`.
        runner:       :class:`~lib.runner.CommandRunner` instance.
        rollback_mgr: :class:`~lib.rollback.RollbackManager` instance.
    """
    for path_regex, type_label in rules:
        runner.run([
            "semanage", "fcontext",
            "-a", "-t", type_label,
            path_regex,
        ])
        rollback_mgr.record(
            ["semanage", "fcontext", "-d", path_regex],
            f"Remove fcontext rule: {path_regex}",
        )


def run_restorecon(splunk_home, splunk_db, runner):
    """
    Run ``restorecon -R`` on *splunk_home* and, when it is outside
    *splunk_home*, on *splunk_db* as well.

    Args:
        splunk_home: Absolute path to the Splunk installation directory.
        splunk_db:   Absolute path to the SPLUNK_DB data directory.
        runner:      :class:`~lib.runner.CommandRunner` instance.
    """
    paths = [splunk_home]
    default_db = os.path.join(splunk_home, "var", "lib", "splunk")
    if os.path.realpath(splunk_db) != os.path.realpath(default_db):
        if runner.preview or os.path.isdir(splunk_db):
            paths.append(splunk_db)
    for path in paths:
        runner.run(["restorecon", "-R", path])


def add_extra_fcontext(path, runner, rollback_mgr):
    """
    Label an additional path (e.g., an NFS-mounted index volume) as
    ``splunk_rw_t`` and immediately run ``restorecon -R`` on it.

    Args:
        path:         Absolute path to label.
        runner:       :class:`~lib.runner.CommandRunner` instance.
        rollback_mgr: :class:`~lib.rollback.RollbackManager` instance.
    """
    path_regex = _path_regex(path)
    runner.run([
        "semanage", "fcontext",
        "-a", "-t", "splunk_rw_t",
        path_regex,
    ])
    rollback_mgr.record(
        ["semanage", "fcontext", "-d", path_regex],
        f"Remove extra fcontext rule: {path_regex}",
    )
    runner.run(["restorecon", "-R", path])


def discover_volume_paths(splunk_home, splunk_db, runner):
    """
    Run ``splunk btool indexes list volume`` to discover custom volume roots
    that live outside ``SPLUNK_DB``.

    Filters out:
    - Lines containing the literal ``$SPLUNK_DB`` variable reference.
    - Lines whose resolved path falls under the resolved ``SPLUNK_DB`` directory
      (handles admins who use the expanded form of the path).

    Results are deduplicated and returned as a sorted list of resolved absolute
    paths.

    Args:
        splunk_home: Absolute path to the Splunk installation directory.
        splunk_db:   Absolute path to the SPLUNK_DB data directory.
        runner:      :class:`~lib.runner.CommandRunner` instance.

    Returns:
        ``list[str]`` of unique volume paths (empty if none found or if the
        btool command is not available).
    """
    btool = os.path.join(splunk_home, "bin", "splunk")

    if runner.preview:
        print(f"[PREVIEW] {btool} btool indexes list volume [...]", flush=True)
    else:
        if not os.path.isfile(btool) or not os.access(btool, os.X_OK):
            return []

    result = runner.run(
        [btool, "btool", "indexes", "list", "volume"],
        check=False,
        capture=True,
    )
    if result is None:   # preview mode
        return []
    if result.returncode != 0:
        return []

    # Build a set of SPLUNK_DB prefixes to filter out (resolved form).
    splunk_db_real = os.path.realpath(splunk_db) if os.path.exists(splunk_db) else splunk_db
    db_prefixes = {splunk_db_real, os.path.join(splunk_db_real, "")}
    # Also add the home-relative default DB path for safety.
    default_db = os.path.join(splunk_home, "var", "lib", "splunk")
    default_real = os.path.realpath(default_db) if os.path.exists(default_db) else default_db
    db_prefixes.add(default_real)
    db_prefixes.add(os.path.join(default_real, ""))

    paths = set()

    for line in result.stdout.splitlines():
        if "=" not in line:
            continue
        key, value = [part.strip() for part in line.split("=", 1)]
        # ``btool indexes list volume`` emits volume roots as ``path = ...``.
        # Keep coldPath/hotPath too so callers remain tolerant of broader btool
        # output or older tests.
        if key not in ("path", "coldPath", "hotPath"):
            continue
        if not value:
            continue
        # Filter: literal $SPLUNK_DB variable reference.
        if value == "$SPLUNK_DB" or value.startswith("$SPLUNK_DB/"):
            continue
        # Filter: expanded SPLUNK_DB paths.
        real_val = os.path.realpath(value) if os.path.exists(value) else value
        if any(real_val.startswith(prefix) for prefix in db_prefixes):
            continue
        paths.add(real_val)

    return sorted(paths)


# ── systemd restorecon drop-in ─────────────────────────────────────────────

def configure_restorecon_dropin(splunk_home, runner, rollback_mgr):
    """
    Add ``ExecStartPre=-/sbin/restorecon -R <splunk_home>`` to the Splunkd
    systemd service via a drop-in override.

    This ensures SELinux file contexts under *splunk_home* are repaired
    automatically before Splunk starts — for example after ``cp``-ing or
    ``rsync``-ing files in from outside the Splunk tree.

    The function:

    1. Checks that ``Splunkd.service`` exists on the system.
    2. Checks whether ``restorecon`` is already present in ``ExecStartPre``
       (via ``systemctl show -P ExecStartPre``).
    3. Applies the drop-in via ``systemctl edit`` (with ``--stdin`` when
       available, falling back to writing the drop-in file directly for
       older systemd versions).
    4. Registers a rollback action (``systemctl revert Splunkd``).

    This is idempotent — calling it multiple times will not duplicate the
    drop-in.

    Args:
        splunk_home:  Absolute path to the Splunk installation directory.
        runner:       :class:`~lib.runner.CommandRunner` instance.
        rollback_mgr: :class:`~lib.rollback.RollbackManager` instance.

    Returns:
        ``True`` if the drop-in was applied, ``False`` if skipped (service
        not found or already configured).
    """
    service = "Splunkd.service"

    # 1. Does the service unit exist?
    result = runner.run(
        ["systemctl", "list-units", "--type=service", "--all", service],
        check=False, capture=True,
    )
    if result is None:  # preview mode
        print(f"  [PREVIEW] Check if {service} exists", flush=True)
        return False
    if result.returncode != 0 or "0 loaded units" in result.stdout:
        return False

    # 2. Is restorecon already configured in ExecStartPre?
    result = runner.run(
        ["systemctl", "show", service, "-P", "ExecStartPre"],
        check=False, capture=True,
    )
    if result and result.returncode == 0 and result.stdout.strip():
        for line in result.stdout.strip().splitlines():
            if "/sbin/restorecon" in line or "restorecon" in line:
                print(
                    f"  restorecon drop-in already configured for {service}",
                    flush=True,
                )
                return True  # already set — idempotent

    # 3. Apply the drop-in
    dropin_content = (
        "# Managed by splunk_selinux_policy_installer — do not hand-edit.\n"
        "[Service]\n"
        f"ExecStartPre=-/sbin/restorecon -R {splunk_home}\n"
    )

    # Prefer systemctl edit --stdin (systemd >= 247, RHEL 9+).
    supports_stdin = _check_systemctl_stdin_flag(runner)
    if supports_stdin:
        runner.run([
            "systemctl", "edit",
            "--drop-in=selinux-restorecon",
            "--stdin", "--force",
            service,
        ], input_data=dropin_content)
    else:
        # Fallback for older systemd (RHEL 7/8): mkdir + write via shell.
        mkdir_cmd = ["mkdir", "-p", _SYSTEMD_DROPIN_DIR]
        runner.run(mkdir_cmd)
        # Write the file via a shell command using tee so it's
        # done through a command, not a direct file write.
        runner.run([
            "sh", "-c",
            f"cat > {_SYSTEMD_DROPIN_FILE} <<'SELINUX_EOF'\n"
            f"{dropin_content}"
            f"SELINUX_EOF",
        ])

    rollback_mgr.record(
        ["systemctl", "daemon-reload"],
        f"Reload systemd after removing drop-in for {service}",
    )
    rollback_mgr.record(
        ["rmdir", "--ignore-fail-on-non-empty", _SYSTEMD_DROPIN_DIR],
        f"Remove empty systemd drop-in dir {_SYSTEMD_DROPIN_DIR}",
    )
    rollback_mgr.record(
        ["rm", "-f", _SYSTEMD_DROPIN_FILE],
        f"Remove systemd drop-in file {_SYSTEMD_DROPIN_FILE}",
    )
    print(
        f"  Configured ExecStartPre restorecon for {service}",
        flush=True,
    )
    return True


def _check_systemctl_stdin_flag(runner):
    """
    Return ``True`` if ``systemctl edit`` supports the ``--stdin`` flag
    (systemd >= 247).  Uses a cached result per session.
    """
    if not hasattr(_check_systemctl_stdin_flag, "_cached"):
        result = runner.run(
            ["systemctl", "edit", "--help"],
            check=False, capture=True,
        )
        if result is None:  # preview
            _check_systemctl_stdin_flag._cached = False
        else:
            _check_systemctl_stdin_flag._cached = "--stdin" in (result.stdout or "")
    return _check_systemctl_stdin_flag._cached
