"""
Rollback manager: records reversible undo actions and executes them in LIFO
order when the installation fails.
"""

import sys


class RollbackManager:
    """
    Tracks reversible actions performed during installation.

    Usage pattern::

        mgr = RollbackManager()
        runner.run(["semodule", "-i", "splunk.pp"])
        mgr.record(["semodule", "-r", "splunk"], "Remove splunk module")

        try:
            ...next step...
        except Exception:
            mgr.rollback(runner)   # undo everything LIFO
            raise
        else:
            mgr.clear()            # success — discard undo stack
    """

    def __init__(self):
        self._stack = []   # list of {"cmd": [...], "description": "..."}

    # ------------------------------------------------------------------
    def record(self, undo_cmd, description):
        """
        Push an undo action onto the stack.

        Args:
            undo_cmd:    Command list that reverses the most recent action.
            description: Human-readable label shown during rollback.
        """
        self._stack.append({"cmd": list(undo_cmd), "description": str(description)})

    # ------------------------------------------------------------------
    def rollback(self, runner):
        """
        Execute all recorded undo actions in LIFO order.

        Each undo step is attempted even if previous steps fail; errors are
        printed as warnings so the operator knows what may need manual cleanup.
        """
        if not self._stack:
            return
        print("\n[ROLLBACK] Installation failed — undoing changes...", flush=True)
        for entry in reversed(self._stack):
            print(f"[ROLLBACK] {entry['description']}", flush=True)
            try:
                runner.run(entry["cmd"], check=True)
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[ROLLBACK WARNING] Undo step failed: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
        print("[ROLLBACK] Complete.", flush=True)
        self._stack.clear()

    # ------------------------------------------------------------------
    def clear(self):
        """Discard the undo stack (call on successful installation)."""
        self._stack.clear()

    # ------------------------------------------------------------------
    def __len__(self):
        return len(self._stack)
