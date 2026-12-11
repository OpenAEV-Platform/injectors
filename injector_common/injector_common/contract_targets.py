"""The contract fields of an injector that takes its targets from a scenario.

The target selector and the assets, asset groups and manual ``targets`` fields
it shows: a chained scenario fills ``targets`` from its scope, or switches the
selector to assets.
"""

from pyoaev.contracts.contract_config import (
    ContractAsset,
    ContractAssetGroup,
    ContractCardinality,
    ContractSelect,
    ContractText,
)

from injector_common.constants import TARGET_SELECTOR_KEY, TARGETS_KEY

MANUAL_SELECTOR = "manual"
ASSETS_SELECTOR = "assets"
ASSET_GROUPS_SELECTOR = "asset-groups"


def manual_targets_field(label: str, **conditions) -> ContractText:
    """The manual ``targets`` field, optional unless ``conditions`` say so."""
    conditions.setdefault("mandatory", False)
    return ContractText(key=TARGETS_KEY, label=label, **conditions)


def scenario_target_fields(
    assets_label: str, asset_groups_label: str, manual_label: str
) -> list:
    """The target selector, manual by default and optional so an inject saved
    before it existed stays ready, then the assets, asset groups and manual
    targets fields, each shown and required for its selector value."""

    def for_selector(value: str, required: bool) -> dict:
        conditions = {
            "visibleConditionFields": [TARGET_SELECTOR_KEY],
            "visibleConditionValues": {TARGET_SELECTOR_KEY: value},
        }
        if required:
            conditions["mandatoryConditionFields"] = [TARGET_SELECTOR_KEY]
            conditions["mandatoryConditionValues"] = {TARGET_SELECTOR_KEY: value}
        return conditions

    return [
        ContractSelect(
            key=TARGET_SELECTOR_KEY,
            label="Type of targets",
            defaultValue=[MANUAL_SELECTOR],
            mandatory=False,
            choices={
                MANUAL_SELECTOR: "Manual",
                ASSETS_SELECTOR: "Assets",
                ASSET_GROUPS_SELECTOR: "Asset groups",
            },
        ),
        ContractAsset(
            cardinality=ContractCardinality.Multiple,
            label=assets_label,
            mandatory=False,
            **for_selector(ASSETS_SELECTOR, required=True),
        ),
        ContractAssetGroup(
            cardinality=ContractCardinality.Multiple,
            label=asset_groups_label,
            mandatory=False,
            **for_selector(ASSET_GROUPS_SELECTOR, required=True),
        ),
        manual_targets_field(
            manual_label, **for_selector(MANUAL_SELECTOR, required=False)
        ),
    ]
