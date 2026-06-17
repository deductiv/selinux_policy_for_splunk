"""
Tests for lib/rollback.py
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, call, patch

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lib.rollback import RollbackManager
from lib.runner import CommandError


def _make_runner(fail_on=None):
    """Return a mock runner whose run() optionally raises CommandError."""
    runner = MagicMock()
    if fail_on is not None:
        def side_effect(cmd, **kwargs):
            if cmd == fail_on:
                raise CommandError(cmd, 1, "simulated failure")
        runner.run.side_effect = side_effect
    return runner


class TestRollbackOrder(unittest.TestCase):
    """Undo actions must fire in LIFO (reverse-record) order."""

    def test_lifo_order(self):
        mgr = RollbackManager()
        mgr.record(["cmd1-undo"], "Undo step 1")
        mgr.record(["cmd2-undo"], "Undo step 2")
        mgr.record(["cmd3-undo"], "Undo step 3")

        runner = _make_runner()
        mgr.rollback(runner)

        self.assertEqual(
            runner.run.call_args_list,
            [
                call(["cmd3-undo"], check=True),
                call(["cmd2-undo"], check=True),
                call(["cmd1-undo"], check=True),
            ],
        )

    def test_single_action_rolled_back(self):
        mgr = RollbackManager()
        mgr.record(["semodule", "-r", "splunk"], "Remove module")
        runner = _make_runner()
        mgr.rollback(runner)
        runner.run.assert_called_once_with(["semodule", "-r", "splunk"], check=True)

    def test_empty_stack_does_nothing(self):
        mgr = RollbackManager()
        runner = _make_runner()
        mgr.rollback(runner)
        runner.run.assert_not_called()

    def test_stack_cleared_after_rollback(self):
        mgr = RollbackManager()
        mgr.record(["undo1"], "Step 1")
        runner = _make_runner()
        mgr.rollback(runner)
        self.assertEqual(len(mgr), 0)


class TestRollbackOnFailure(unittest.TestCase):
    """A failing undo step should not abort subsequent undo steps."""

    def test_error_in_undo_does_not_abort_remaining(self):
        mgr = RollbackManager()
        mgr.record(["undo1"], "Undo 1")
        mgr.record(["undo2-will-fail"], "Undo 2 (will fail)")
        mgr.record(["undo3"], "Undo 3")

        runner = _make_runner(fail_on=["undo2-will-fail"])
        # Should complete without raising despite the failing undo step.
        mgr.rollback(runner)

        called_cmds = [c[0][0] for c in runner.run.call_args_list]
        # All three undos were attempted even though the middle one failed.
        self.assertIn(["undo3"], called_cmds)
        self.assertIn(["undo2-will-fail"], called_cmds)
        self.assertIn(["undo1"], called_cmds)

    def test_rollback_still_lifo_when_step_fails(self):
        mgr = RollbackManager()
        mgr.record(["a"], "A")
        mgr.record(["b"], "B — fails")
        mgr.record(["c"], "C")
        runner = _make_runner(fail_on=["b"])
        mgr.rollback(runner)
        cmds = [c[0][0] for c in runner.run.call_args_list]
        self.assertEqual(cmds, [["c"], ["b"], ["a"]])


class TestClear(unittest.TestCase):
    """clear() should prevent rollback from executing any actions."""

    def test_clear_empties_stack(self):
        mgr = RollbackManager()
        mgr.record(["undo1"], "Step 1")
        mgr.record(["undo2"], "Step 2")
        mgr.clear()
        self.assertEqual(len(mgr), 0)

    def test_rollback_after_clear_does_nothing(self):
        mgr = RollbackManager()
        mgr.record(["undo1"], "Step 1")
        mgr.clear()
        runner = _make_runner()
        mgr.rollback(runner)
        runner.run.assert_not_called()

    def test_len_reflects_stack_size(self):
        mgr = RollbackManager()
        self.assertEqual(len(mgr), 0)
        mgr.record(["a"], "A")
        self.assertEqual(len(mgr), 1)
        mgr.record(["b"], "B")
        self.assertEqual(len(mgr), 2)
        mgr.clear()
        self.assertEqual(len(mgr), 0)


if __name__ == "__main__":
    unittest.main()
