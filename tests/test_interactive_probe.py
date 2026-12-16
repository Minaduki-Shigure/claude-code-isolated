"""Regression tests for the native /effort dialog in the offline CLI probe."""
import unittest

from interactive_probe import effort_menu_visible, visible_text


class InteractiveProbeTests(unittest.TestCase):
    def test_effort_menu_accepts_both_hint_capitalizations(self):
        for hint in ("Tab to toggle", "tab to toggle"):
            with self.subTest(hint=hint):
                self.assertTrue(effort_menu_visible([
                    "Effort    Faster   Smarter", "Ultracode on",
                    "low medium high xhigh max", hint + " Ultracode",
                ]))

    def test_effort_menu_requires_both_markers_in_the_current_frame(self):
        for rows in (["tab to toggle"], ["Ultracode on"], ["Tab to togg", "Ultracode"]):
            with self.subTest(rows=rows):
                self.assertFalse(effort_menu_visible(rows))
        cancelled = ["◈ max · ultracode · /effort", "⏵⏵ auto mode on (shift+tab to cycle)"]
        self.assertFalse(effort_menu_visible(cancelled))
        self.assertIn("automodeon", visible_text(cancelled))
