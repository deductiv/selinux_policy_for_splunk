"""
SELinux file context management via ``semanage fcontext`` and ``restorecon``.

The compiled ``.fc`` file contains static ``/opt/splunk`` defaults.  This
module applies ``semanage fcontext`` rules for the *actual* detected paths
(which may differ from ``/opt/splunk``) so that labels are always correct
regardless of where Splunk is installed or where SPLUNK_DB points.
"""

import os
import re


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
        db = re.escape(splunk_db.rstrip("/"))
        rules.append((f"{db}(/.*)?", "splunk_rw_t"))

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
    path_regex = re.escape(path.rstrip("/")) + "(/.*)?'"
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
    Run ``splunk btool indexes list volume`` to discover custom cold/hot volume
    paths that live outside ``SPLUNK_DB``.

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
        # Filter: only coldPath or hotPath assignments.
        if not re.search(r"(cold|hot)Path\s*=", line):
            continue
        # Filter: skip sub-key lines like "Path.xxx = ...".
        if re.search(r"Path\.\s*\w", line):
            continue
        # Extract the value after the '=' sign.
        if "=" not in line:
            continue
        value = line.split("=", 1)[1].strip()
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
