"""
SELinux policy compilation and module installation.
"""

import os
import shutil
import tempfile


def copy_interface_file(src_if, policy_dir, runner, rollback_mgr):
    """
    Copy ``splunk.if`` to the SELinux policy interface include directory.

    If a previous version of the file already exists it is backed up so that
    rollback can restore the original.

    Args:
        src_if:       Absolute path to the ``splunk.if`` source file.
        policy_dir:   SELinux devel directory (contains Makefile).
        runner:       :class:`~lib.runner.CommandRunner` instance.
        rollback_mgr: :class:`~lib.rollback.RollbackManager` instance.
    """
    services_dir = os.path.join(policy_dir, "include", "services")
    dest = os.path.join(services_dir, "splunk.if")
    backup = dest + ".bak_selinux_installer"

    existed_before = os.path.isfile(dest)

    if runner.preview:
        print(f"[PREVIEW] copy {src_if} -> {dest}", flush=True)
    else:
        os.makedirs(services_dir, exist_ok=True)
        if existed_before:
            shutil.copy2(dest, backup)
        shutil.copy2(src_if, dest)

    if existed_before:
        rollback_mgr.record(
            ["sh", "-c", f"mv '{backup}' '{dest}'"],
            f"Restore original {dest}",
        )
    else:
        rollback_mgr.record(
            ["rm", "-f", dest],
            f"Remove copied interface file {dest}",
        )


def compile_policy(src_dir, policy_dir, rhel_major, runner):
    """
    Compile the SELinux policy module by invoking ``make``.

    The make command is run inside *src_dir* so that the Makefile can locate
    ``splunk.te`` and produce ``splunk.pp`` in the same directory.

    Args:
        src_dir:    Directory containing ``splunk.te`` (the repository root).
        policy_dir: SELinux devel directory (contains Makefile).
        rhel_major: int RHEL major version, or None.  When 7, ``DISTRO=rhel7``
                    is appended to the make invocation.
        runner:     :class:`~lib.runner.CommandRunner` instance.

    Returns:
        Absolute path to the compiled ``splunk.pp`` file.

    Raises:
        FileNotFoundError: when make succeeds but ``splunk.pp`` is missing.
    """
    make_cmd = ["make", "-f", os.path.join(policy_dir, "Makefile")]
    if rhel_major == 7:
        make_cmd.append("DISTRO=rhel7")

    runner.run(make_cmd, cwd=src_dir)

    pp_path = os.path.join(src_dir, "splunk.pp")
    if not runner.preview and not os.path.isfile(pp_path):
        raise FileNotFoundError(
            f"Compiled policy file not found at {pp_path} after make.\n"
            "Check make output above for errors."
        )
    return pp_path


def install_module(pp_path, runner, rollback_mgr):
    """
    Install the compiled ``.pp`` module via ``semodule -i``.

    Records ``semodule -r splunk`` as the rollback action.
    """
    runner.run(["semodule", "-i", pp_path])
    rollback_mgr.record(
        ["semodule", "-r", "splunk"],
        "Remove splunk SELinux module (semodule -r splunk)",
    )


def set_permissive(runner, rollback_mgr):
    """
    Place the ``splunk_t`` domain in permissive mode.

    Records ``semanage permissive -d splunk_t`` as the rollback action.
    """
    runner.run(["semanage", "permissive", "-a", "splunk_t"])
    rollback_mgr.record(
        ["semanage", "permissive", "-d", "splunk_t"],
        "Remove splunk_t from permissive domains",
    )


def check_module_syntax(te_path, runner, policy_dir=None, rhel_major=None):
    """
    Run a policy syntax check on *te_path*.

    When *policy_dir* is provided, this uses the SELinux reference-policy
    Makefile in a temporary copy of the module sources.  That is the correct
    path for ``.te`` files that use M4 policy macros such as
    ``policy_module``.  Without *policy_dir*, it falls back to a raw
    ``checkmodule`` invocation for compatibility with existing callers.

    Returns:
        ``(passed: bool, message: str)``
    """
    if policy_dir:
        with tempfile.TemporaryDirectory() as tmpdir:
            src_dir = os.path.dirname(os.path.abspath(te_path))
            for name in ("splunk.te", "splunk.if", "splunk.fc"):
                src = os.path.join(src_dir, name)
                if os.path.exists(src):
                    shutil.copy2(src, os.path.join(tmpdir, name))

            make_cmd = ["make", "-f", os.path.join(policy_dir, "Makefile")]
            if rhel_major == 7:
                make_cmd.append("DISTRO=rhel7")

            try:
                result = runner.run(
                    make_cmd,
                    cwd=tmpdir,
                    check=False,
                    capture=True,
                )
            except OSError as exc:
                return False, f"policy syntax check failed: {exc}"
            if result is None:
                return True, "policy syntax check skipped (preview mode)"
            if result.returncode == 0:
                return True, "policy syntax OK"
            msg = (result.stderr or result.stdout or "").strip()
            return False, f"policy syntax error: {msg}"

    with tempfile.TemporaryDirectory() as tmpdir:
        mod_path = os.path.join(tmpdir, "splunk.mod")
        try:
            result = runner.run(
                ["checkmodule", "-M", "-m", "-o", mod_path, te_path],
                check=False,
                capture=True,
            )
        except OSError as exc:
            return False, f"policy syntax check failed: {exc}"
        if result is None:
            # Preview mode — treat as pass
            return True, "checkmodule skipped (preview mode)"
        if result.returncode == 0:
            return True, "policy syntax OK"
        msg = (result.stderr or result.stdout or "").strip()
        return False, f"policy syntax error: {msg}"
