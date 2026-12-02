"""Tests for tools/check_abi.py.

The gate's own failure modes are the thing worth testing: a checker that
silently passes a changed signature is worse than no checker. Each case below
mutates a header copy and asserts the checker reports the change.
"""

import json
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import abi_contract  # noqa: E402
import check_abi  # noqa: E402

ROOT = TOOLS.parent
HEADER = ROOT / "bindings" / "ffi" / "rci.h"


def read_header():
    return HEADER.read_text(encoding="utf-8")


def functions(text):
    return abi_contract.parse_header(text)


def real_lock():
    return json.loads((ROOT / "bindings" / "ffi" / "abi-lock.json").read_text(encoding="utf-8"))


class MarkerTests(unittest.TestCase):
    def test_every_prototype_has_a_marker(self):
        for function in functions(read_header()):
            self.assertIsNotNone(function.since, f"{function.name} has no @since")
            self.assertIsNotNone(function.added, f"{function.name} has no date")

    def test_a_marker_only_attaches_to_the_comment_touching_the_prototype(self):
        text = """
/* @since ABI 1 (2026-01-01) */
/* unrelated */

int rci_a(void);
/* @since ABI 2 (2026-02-02) */
char *rci_b(void);
"""
        parsed = functions(text)
        self.assertEqual([f.name for f in parsed], ["rci_a", "rci_b"])
        self.assertIsNone(parsed[0].since, "a marker on another comment must not attach")
        self.assertEqual(parsed[1].since, 2)

    def test_parameter_names_are_documentation_but_types_are_not(self):
        left = functions("char *rci_x(const char *a, int b);")[0]
        right = functions("char *rci_x(const char *c, int d);")[0]
        self.assertEqual(abi_contract.signature(left), abi_contract.signature(right))
        owned = functions("char *rci_x(char *a, int b);")[0]
        self.assertNotEqual(abi_contract.signature(left), abi_contract.signature(owned), "constness is ownership")


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.text = read_header()
        self.lock = real_lock()

    def test_the_real_header_matches_its_lock(self):
        self.assertEqual(check_abi.problems(self.text, functions(self.text), self.lock), [])

    def test_a_changed_return_is_reported(self):
        changed = self.text.replace("char *rci_client_profile(RciClient *handle);", "const char *rci_client_profile(RciClient *handle);")
        self.assertNotEqual(changed, self.text)
        found = check_abi.problems(changed, functions(changed), self.lock)
        self.assertTrue(any("rci_client_profile" in line and "return changed" in line for line in found))

    def test_an_added_parameter_is_reported(self):
        changed = self.text.replace("char *rci_targets(void);", "char *rci_targets(int flavor);")
        found = check_abi.problems(changed, functions(changed), self.lock)
        self.assertTrue(any("rci_targets" in line and "parameter list changed" in line for line in found))

    def test_a_removed_function_is_reported(self):
        marker = self.text.index("/* @since ABI 2 (2026-11-25) */\nchar *rci_client_activity")
        changed = self.text.replace("/* @since ABI 2 (2026-11-25) */\nchar *rci_client_activity(RciClient *handle);\n", "")
        self.assertNotEqual(marker, -1)
        found = check_abi.problems(changed, functions(changed), self.lock)
        self.assertTrue(any("rci_client_activity" in line and "no longer declares" in line for line in found))

    def test_a_new_function_is_reported_until_frozen(self):
        changed = self.text.replace("/* Free a handle;", "/* @since ABI 2 (2026-01-01) */\nchar *rci_new_thing(void);\n\n/* Free a handle;")
        found = check_abi.problems(changed, functions(changed), self.lock)
        self.assertTrue(any("rci_new_thing" in line and "new ABI function" in line for line in found))

    def test_the_enforcement_mechanism_must_stay_in_place(self):
        # `mechanism_problems` reads the real files; its own passing state is
        # the assertion here. A dedicated negative case would need to delete a
        # tracked build file, which the suite must not do.
        self.assertEqual(check_abi.mechanism_problems(), [])

    def test_a_lock_version_that_disagrees_with_the_header_is_reported(self):
        lock = dict(real_lock())
        lock["abi"] = lock["abi"] + 1
        found = check_abi.problems(self.text, functions(self.text), lock)
        self.assertTrue(any(f"abi-lock.json is at ABI {lock['abi']}" in line for line in found))

    def test_a_moved_since_marker_is_reported(self):
        changed = self.text.replace("/* @since ABI 1 (2026-11-12) */\nvoid rci_client_free", "/* @since ABI 2 (2026-11-25) */\nvoid rci_client_free")
        found = check_abi.problems(changed, functions(changed), self.lock)
        self.assertTrue(any("rci_client_free" in line and "marker says" in line for line in found))


class FreezeTests(unittest.TestCase):
    def test_add_freezes_a_new_function_at_the_current_version(self):
        text = read_header().replace(
            "/* Free a handle;", "/* @since ABI 2 (2026-01-01) */\nchar *rci_new_thing(void);\n\n/* Free a handle;"
        )
        frozen = check_abi.add(real_lock(), functions(text), 2)
        self.assertIn("rci_new_thing", frozen["functions"])
        self.assertEqual(frozen["functions"]["rci_new_thing"]["since"], 2)

    def test_add_refuses_to_approve_a_shape_change(self):
        text = read_header().replace("char *rci_targets(void);", "char *rci_targets(int flavor);")
        with self.assertRaises(SystemExit):
            check_abi.add(real_lock(), functions(text), 2)


class GuardTests(unittest.TestCase):
    def test_the_checked_in_guard_matches_the_lock(self):
        lock = real_lock()
        self.assertEqual(open(check_abi.contract.GUARD, encoding="utf-8").read(), check_abi.guard_source(lock))

    def test_the_guard_pins_one_line_per_function(self):
        lock = real_lock()
        pins = [line for line in check_abi.guard_source(lock).splitlines() if line.strip().startswith("const _:")]
        self.assertEqual(len(pins), len(lock["functions"]))
        self.assertEqual(check_abi.guard_source(lock).count("pub const ABI_GUARD_FUNCTIONS"), 1)

    def test_generating_the_guard_is_deterministic(self):
        lock = real_lock()
        self.assertEqual(check_abi.guard_source(lock), check_abi.guard_source(lock))


if __name__ == "__main__":
    unittest.main()
