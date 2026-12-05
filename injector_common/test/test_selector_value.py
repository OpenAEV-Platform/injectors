import unittest

from injector_common.targets import Targets


class TestSelectorValue(unittest.TestCase):
    def test_string_is_kept(self):
        self.assertEqual(Targets.selector_value("assets"), "assets")

    def test_one_element_list_is_its_value(self):
        # A client writing the inject content directly may store the select
        # field in the shape of its defaultValue: ["assets"].
        self.assertEqual(Targets.selector_value(["assets"]), "assets")
        self.assertEqual(Targets.selector_value(("manual",)), "manual")

    def test_empty_or_ambiguous_list_matches_no_selector(self):
        self.assertEqual(Targets.selector_value([]), "")
        self.assertEqual(Targets.selector_value(["assets", "manual"]), "")


if __name__ == "__main__":
    unittest.main()
