#!/usr/bin/env python3
"""
Splunk SELinux Policy Installer

Compiles and installs the SELinux policy module for Splunk, applies file
context labels for the detected installation paths, and optionally configures
role-based access controls.

Intended to be invoked via install.sh, which locates Splunk's bundled Python
runtime and delegates here:

    ./install.sh [options]

Options:
  --splunk-home PATH      Splunk installation directory (default: auto-detect)
  --dry-run               Preflight validation: check all prerequisites and
                          report pass/fail for each one.  Makes no changes.
  --preview               Print every command that would be run without
                          executing any of them.
  --verbose               Show full output of each command.
  --permissive            Set splunk_t domain permissive after install.
  --configure-rbac GROUP  Configure RBAC for the given POSIX group name.
  --add-fcontext PATH     Add splunk_rw_t label to PATH (repeatable).
  -h, --help              Show this message.
"""

import argparse
import os
import sys

# Allow running the script directly from the repository root.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from lib.detect import (
    get_os_info,
    is_debian_based,
    get_rhel_major,
    find_splunk_home,
    get_splunk_db,
    get_selinux_policy_dir,
)
from lib.runner import CommandRunner, CommandError
from lib.rollback import RollbackManager
from lib.deps import check_required_tools, get_install_hint, check_selinux_enabled
from lib.policy import (
    copy_interface_file,
    compile_policy,
    install_module,
    set_permissive,
    check_module_syntax,
)
from lib.fcontext import (
    build_fcontext_rules,
    apply_fcontext_rules,
    run_restorecon,
    add_extra_fcontext,
    discover_volume_paths,
    configure_restorecon_dropin,
)
from lib.rbac import configure_rbac


# ── CLI ────────────────────────────────────────────────────────────────────

def _build_parser():
    p = argparse.ArgumentParser(
        description="Install Splunk SELinux policy module",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--splunk-home", metavar="PATH",
        help="Splunk installation directory (overrides SPLUNK_HOME env and auto-detect)",
    )
    p.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Preflight validation: verify all prerequisites are met and report "
            "pass/fail for each check.  No changes are made to the system."
        ),
    )
    p.add_argument(
        "--preview", action="store_true",
        help="Print all commands in execution order without running them.",
    )
    p.add_argument(
        "--verbose", action="store_true",
        help="Show full output from each command.",
    )
    p.add_argument(
        "--permissive", action="store_true",
        help="Set splunk_t domain permissive after installation.",
    )
    p.add_argument(
        "--configure-rbac", metavar="GROUP",
        help="Configure SELinux RBAC for the named POSIX group.",
    )
    p.add_argument(
        "--add-fcontext", metavar="PATH", action="append", default=[],
        help=(
            "Apply splunk_rw_t label to PATH (e.g. an NFS-mounted index "
            "volume).  May be repeated."
        ),
    )
    return p


# ── dry-run preflight ──────────────────────────────────────────────────────

def _run_dry_run(
    splunk_home,
    splunk_db,
    rhel_major,
    src_dir,
    policy_dir,
    splunk_home_error="",
    policy_dir_error="",
):
    """
    Execute all preflight checks and print a pass/fail line for each one.

    Returns True when every check passed, False otherwise.
    """
    results = []

    def record(label, passed, detail=""):
        results.append((label, passed))
        status = "PASS" if passed else "FAIL"
        suffix = f": {detail}" if detail else ""
        print(f"  [{status}] {label}{suffix}", flush=True)

    print("\nPreflight checks:", flush=True)
    print("-" * 62, flush=True)

    # 1. Running as root
    is_root = (os.getuid() == 0)
    record(
        "Running as root",
        is_root,
        "yes" if is_root else "semodule and semanage require root",
    )

    # 2. SELinux enabled
    selinux_ok, mode = check_selinux_enabled()
    record(
        "SELinux enabled",
        selinux_ok,
        f"mode={mode}" if selinux_ok else f"SELinux is {mode}; enable it first",
    )

    # 3. Required tools
    missing = check_required_tools(rhel_major)
    if missing:
        hint = get_install_hint(rhel_major)
        record("Required tools", False, f"missing: {', '.join(missing)}")
        print(f"         Fix: {hint}", flush=True)
    else:
        record("Required tools", True, "all present")

    # 4. Policy development Makefile
    makefile = os.path.join(policy_dir, "Makefile") if policy_dir else ""
    makefile_exists = bool(makefile and os.path.isfile(makefile))
    record(
        "Policy devel Makefile",
        makefile_exists,
        policy_dir if makefile_exists else (policy_dir_error or f"not found in {policy_dir}"),
    )

    # 5. Policy interface dir writable
    services_dir = os.path.join(policy_dir, "include", "services") if policy_dir else ""
    writable = False
    if policy_dir:
        writable = os.access(services_dir, os.W_OK) if os.path.isdir(services_dir) \
            else os.access(policy_dir, os.W_OK)
    record(
        "Policy interface dir writable",
        writable,
        services_dir or (policy_dir_error or "policy directory not found"),
    )

    # 6. Splunk home exists
    splunk_home_exists = bool(splunk_home and os.path.isdir(splunk_home))
    record(
        "Splunk home directory",
        splunk_home_exists,
        splunk_home if splunk_home else splunk_home_error,
    )

    # 7. SPLUNK_DB exists
    splunk_db_exists = bool(splunk_db and os.path.isdir(splunk_db))
    record(
        "SPLUNK_DB directory",
        splunk_db_exists,
        splunk_db if splunk_db else "SPLUNK_HOME not found",
    )

    # 8. Policy .te syntax check via policy Makefile
    te_path = os.path.join(src_dir, "splunk.te")
    if "make" in missing or not makefile_exists:
        passed, msg = False, "skipped because make or policy Makefile is unavailable"
    else:
        # Use a real (non-preview) runner for this read-only check.
        syntax_runner = CommandRunner(preview=False, verbose=False)
        passed, msg = check_module_syntax(
            te_path,
            syntax_runner,
            policy_dir=policy_dir,
            rhel_major=rhel_major,
        )
    record("Policy .te syntax (policy Makefile)", passed, msg)

    print("-" * 62, flush=True)
    all_passed = all(p for _, p in results)
    overall = "PASS — ready to install" if all_passed else "FAIL — fix issues above before installing"
    print(f"\nResult: {overall}\n", flush=True)
    return all_passed


# ── main install flow ──────────────────────────────────────────────────────

def main(argv=None):
    args = _build_parser().parse_args(argv)
    src_dir = _HERE

    # ── Debian / AppArmor guard ────────────────────────────────────────
    os_info = get_os_info()
    if is_debian_based(os_info):
        print(
            "ERROR: SELinux policy installation is only supported on RHEL-family\n"
            "       distributions.  Debian/Ubuntu systems use AppArmor by default;\n"
            "       this installer does not configure AppArmor profiles.",
            file=sys.stderr,
        )
        sys.exit(1)

    rhel_major = get_rhel_major(os_info)

    if args.dry_run:
        splunk_home = None
        splunk_home_error = ""
        splunk_db = None
        policy_dir = None
        policy_dir_error = ""

        try:
            splunk_home = find_splunk_home(args.splunk_home)
            splunk_db = get_splunk_db(splunk_home)
        except EnvironmentError as exc:
            splunk_home_error = str(exc)

        try:
            policy_dir = get_selinux_policy_dir()
        except EnvironmentError as exc:
            policy_dir_error = str(exc)

        passed = _run_dry_run(
            splunk_home,
            splunk_db,
            rhel_major,
            src_dir,
            policy_dir,
            splunk_home_error=splunk_home_error,
            policy_dir_error=policy_dir_error,
        )
        sys.exit(0 if passed else 1)

    # ── Splunk path detection ──────────────────────────────────────────
    try:
        splunk_home = find_splunk_home(args.splunk_home)
    except EnvironmentError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    splunk_db = get_splunk_db(splunk_home)

    # ── Policy directory detection ─────────────────────────────────────
    try:
        policy_dir = get_selinux_policy_dir()
    except EnvironmentError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    # ── Dependency check ───────────────────────────────────────────────
    include_rbac = bool(args.configure_rbac)
    missing = check_required_tools(rhel_major, include_rbac=include_rbac)
    if missing:
        hint = get_install_hint(rhel_major, include_rbac=include_rbac)
        print(
            f"ERROR: Missing required tools: {', '.join(missing)}\n"
            f"       Install with: {hint}",
            file=sys.stderr,
        )
        sys.exit(1)

    runner = CommandRunner(preview=args.preview, verbose=args.verbose)
    rollback_mgr = RollbackManager()

    print("Installing Splunk SELinux policy module", flush=True)
    print(f"  SPLUNK_HOME  = {splunk_home}", flush=True)
    print(f"  SPLUNK_DB    = {splunk_db}", flush=True)
    print(f"  Policy dir   = {policy_dir}", flush=True)
    print(f"  RHEL major   = {rhel_major or 'unknown (no DISTRO= flag will be set)'}", flush=True)
    if args.preview:
        print("  Mode         = PREVIEW — no changes will be made", flush=True)
    print(flush=True)

    try:
        # 1. Copy interface file
        print("[1/5] Copying splunk.if to policy include directory...", flush=True)
        copy_interface_file(
            os.path.join(src_dir, "splunk.if"),
            policy_dir,
            runner,
            rollback_mgr,
        )

        # 2. Compile policy
        print("[2/5] Compiling policy module...", flush=True)
        pp_path = compile_policy(src_dir, policy_dir, rhel_major, runner)

        # 3. Install module
        print("[3/5] Installing policy module...", flush=True)
        install_module(pp_path, runner, rollback_mgr)

        # 4. Apply file context labels
        print("[4/5] Applying file context labels...", flush=True)
        rules = build_fcontext_rules(splunk_home, splunk_db)
        apply_fcontext_rules(rules, runner, rollback_mgr)
        for extra_path in args.add_fcontext:
            add_extra_fcontext(extra_path, runner, rollback_mgr)

        # Auto-discover custom volume (cold/hot) paths from Splunk config
        # and label those outside SPLUNK_DB with splunk_rw_t.
        volume_paths = discover_volume_paths(splunk_home, splunk_db, runner)
        if volume_paths:
            print(
                f"  Discovered {len(volume_paths)} custom volume path(s):",
                flush=True,
            )
            for vp in volume_paths:
                print(f"    {vp}", flush=True)
                add_extra_fcontext(vp, runner, rollback_mgr)

        run_restorecon(splunk_home, splunk_db, runner)

        # 5. Optional post-install steps
        print("[5/5] Optional configuration...", flush=True)
        if args.permissive:
            print("  Setting splunk_t permissive...", flush=True)
            set_permissive(runner, rollback_mgr)
        if args.configure_rbac:
            print(f"  Configuring RBAC for group '{args.configure_rbac}'...", flush=True)
            configure_rbac(args.configure_rbac, runner, rollback_mgr)
        print("  Configuring systemd restorecon drop-in...", flush=True)
        configure_restorecon_dropin(splunk_home, runner, rollback_mgr)

    except (CommandError, EnvironmentError, OSError) as exc:
        print(f"\nERROR: {exc}", file=sys.stderr, flush=True)
        rollback_mgr.rollback(runner)
        sys.exit(1)

    rollback_mgr.clear()

    print("\nInstallation complete.", flush=True)
    print(
        "\nNext steps:\n"
        "  1. Restart Splunk:\n"
        "       RHEL 8/9: systemctl restart Splunkd\n"
        "       RHEL 7:   /etc/init.d/splunk restart\n"
        "  2. Confirm the domain:\n"
        "       ps -eZ | grep splunk\n"
        "  3. Review audit log for denials before enforcing:\n"
        "       ausearch -m avc -ts recent | grep splunk\n"
        "  4. When satisfied, remove permissive mode if it was set:\n"
        "       semanage permissive -d splunk_t",
        flush=True,
    )
    if args.preview:
        print("\n(Preview mode: no changes were made)", flush=True)


if __name__ == "__main__":
    main()
