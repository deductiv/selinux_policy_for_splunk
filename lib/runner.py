"""
Command runner with preview mode and structured error reporting.

All external commands executed by the installer flow through CommandRunner so
that preview mode (``--preview``) and verbose output are handled consistently
in one place.
"""

import shlex
import subprocess
import sys


class CommandError(Exception):
    """Raised when a subprocess exits with a non-zero return code."""

    def __init__(self, cmd, returncode, stderr=""):
        self.cmd = cmd
        self.returncode = returncode
        self.stderr = stderr
        cmd_str = shlex.join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        super().__init__(
            f"Command failed (exit {returncode}): {cmd_str}"
            + (f"\n{stderr}" if stderr else "")
        )


class CommandRunner:
    """
    Executes shell commands with optional preview and verbose modes.

    In preview mode commands are printed with a ``[PREVIEW]`` prefix and
    never actually executed — ``run()`` returns ``None``.
    """

    def __init__(self, preview=False, verbose=False):
        self.preview = preview
        self.verbose = verbose

    # ------------------------------------------------------------------
    def _fmt(self, cmd):
        return shlex.join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)

    # ------------------------------------------------------------------
    def run(self, cmd, *, check=True, capture=False, input_data=None, cwd=None):
        """
        Execute *cmd*.

        Args:
            cmd:        Command as a list of strings (preferred) or a string.
            check:      Raise :class:`CommandError` on non-zero exit.
            capture:    Return stdout as a string rather than printing it.
            input_data: Optional string passed to the subprocess's stdin.
            cwd:        Working directory for the subprocess.

        Returns:
            :class:`subprocess.CompletedProcess`, or ``None`` in preview mode.

        Raises:
            :class:`CommandError`: when *check* is ``True`` and exit code ≠ 0.
        """
        if isinstance(cmd, str):
            cmd = shlex.split(cmd)

        if self.preview:
            print(f"[PREVIEW] {self._fmt(cmd)}", flush=True)
            return None

        if self.verbose:
            print(f"+ {self._fmt(cmd)}", flush=True)

        result = subprocess.run(
            cmd,
            check=False,
            capture_output=capture,
            text=True,
            input=input_data,
            cwd=cwd,
        )

        if self.verbose and not capture and result.stdout:
            print(result.stdout, end="", flush=True)
        if self.verbose and result.stderr:
            print(result.stderr, end="", file=sys.stderr, flush=True)

        if check and result.returncode != 0:
            stderr = ""
            if capture:
                stderr = (result.stderr or "").strip()
            else:
                stderr = (result.stdout or "" + "\n" + (result.stderr or "")).strip()
            raise CommandError(cmd, result.returncode, stderr)

        return result
