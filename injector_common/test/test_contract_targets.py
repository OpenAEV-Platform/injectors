import unittest

from injector_common.constants import TARGET_SELECTOR_KEY, TARGETS_KEY
from injector_common.contract_targets import (
    ASSET_GROUPS_SELECTOR,
    ASSETS_SELECTOR,
    MANUAL_SELECTOR,
    scenario_target_fields,
)


class TestScenarioTargetFields(unittest.TestCase):
    def test_each_field_shows_for_its_selector_and_only_assets_are_required(self):
        selector, assets, groups, manual = scenario_target_fields(
            "Assets label", "Groups label", "Manual label"
        )

        self.assertEqual(selector.key, TARGET_SELECTOR_KEY)
        self.assertEqual(selector.defaultValue, [MANUAL_SELECTOR])
        self.assertFalse(selector.mandatory)
        for field, value, required in (
            (assets, ASSETS_SELECTOR, True),
            (groups, ASSET_GROUPS_SELECTOR, True),
            (manual, MANUAL_SELECTOR, False),
        ):
            self.assertFalse(field.mandatory)
            self.assertEqual(field.visibleConditionValues, {TARGET_SELECTOR_KEY: value})
            if required:
                self.assertEqual(
                    field.mandatoryConditionValues, {TARGET_SELECTOR_KEY: value}
                )
            else:
                self.assertFalse(field.mandatoryConditionValues)
        self.assertEqual(manual.key, TARGETS_KEY)
        self.assertEqual(manual.label, "Manual label")


if __name__ == "__main__":
    unittest.main()
