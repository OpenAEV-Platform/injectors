import unittest
from unittest.mock import MagicMock, patch

import shodan.injector.openaev_shodan as module


@patch.object(module, "ShodanClientAPI")
class TestShodanInjector(unittest.TestCase):
    def test_shodaninjector_init(self, m_api):
        config = MagicMock()
        helper = MagicMock()

        injector = module.ShodanInjector(config=config, helper=helper)

        self.assertEqual(injector.config, config)
        self.assertEqual(injector.helper, helper)
        self.assertEqual(injector.shodan_client_api, m_api.return_value)

        m_api.assert_called_once_with(config, helper)

    def test_shodaninjector_normalize_input_data_case_asset_groups(self, m_api):
        config = MagicMock()
        helper = MagicMock()

        injector = module.ShodanInjector(config=config, helper=helper)

        inject_content = {
            "expectations": [],
            "target_selector": "asset-groups",
            "target_property_selector": "automatic",
            "auto_create_assets": False,
            "hostname": "",
            "organization": "",
        }
        # The asset group holds more assets than the ones in the message: the
        # platform only sends the assets the user launching the inject has clearance on.
        asset_zero = {
            "asset_id": "asset-zero-id",
            "asset_hostname": "asset.hostname.local",
            "asset_ips": ["1.2.3.4"],
            "asset_seen_ip": "1.2.3.4",
            "asset_groups": [{"asset_group_id": "group-id"}],
        }
        asset_one = {
            "asset_id": "asset-one-id",
            "asset_hostname": "endpoint.hostname.local",
            "asset_ips": ["5.6.7.8"],
            "asset_seen_ip": "5.6.7.8",
            "asset_groups": [{"asset_group_id": "group-id"}],
        }
        data = {
            "injection": {
                "inject_injector_contract": {
                    "convertedContent": {
                        "contract_id": module.ShodanContractId.CVE_ENUMERATION.value
                    }
                },
                "inject_content": inject_content,
            },
            "assetGroups": [
                {"asset_group_id": "group-id", "asset_group_name": "Group"}
            ],
            "assets": [asset_zero, asset_one],
        }

        normalize_input_data = injector._normalize_input_data(
            data, inject_content, "asset-groups", "automatic"
        )

        targets = normalize_input_data.targets
        self.assertEqual(targets.selector_key, "asset-groups")
        self.assertEqual(targets.asset_ids, ["asset-zero-id", "asset-one-id"])
        self.assertEqual(
            targets.hostnames, ["asset.hostname.local", "endpoint.hostname.local"]
        )
        self.assertEqual(targets.ips, ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(targets.seen_ips, ["1.2.3.4", "5.6.7.8"])
        # The assets of the groups are never fetched from the API, which would
        # bypass the clearance filtering done by the platform.
        helper.api.endpoint.searchTargets.assert_not_called()

    def test_shodaninjector_build_targets_from_assets_case_automatic(self, m_api):
        config = MagicMock()
        helper = MagicMock()

        injector = module.ShodanInjector(config=config, helper=helper)

        selector_property = "automatic"
        targets = {
            "assets": [],
            "asset_ids": [],
            "ips": [],
            "hostnames": [],
            "seen_ips": [],
        }
        asset_zero = {
            "asset_id": "asset-zero-id",
            "asset_hostname": "asset.hostname.local",
            "asset_ips": ["1.2.3.4"],
            "asset_seen_ip": "1.2.3.4",
        }
        asset_one = {
            "asset_id": "asset-one-id",
            "asset_hostname": "endpoint.hostname.local",
            "asset_ips": ["5.6.7.8"],
            "asset_seen_ip": "5.6.7.8",
        }
        assets = [asset_zero, asset_one]

        injector._build_targets_from_assets(selector_property, targets, assets)

        self.assertEqual(targets["asset_ids"], ["asset-zero-id", "asset-one-id"])
        self.assertEqual(
            targets["hostnames"], ["asset.hostname.local", "endpoint.hostname.local"]
        )
        self.assertEqual(targets["ips"], ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(targets["seen_ips"], ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(
            targets["assets"],
            [
                {
                    "asset_id": "asset-zero-id",
                    "asset_hostname": "asset.hostname.local",
                    "asset_ips": ["1.2.3.4"],
                    "asset_seen_ip": "1.2.3.4",
                },
                {
                    "asset_id": "asset-one-id",
                    "asset_hostname": "endpoint.hostname.local",
                    "asset_ips": ["5.6.7.8"],
                    "asset_seen_ip": "5.6.7.8",
                },
            ],
        )

    def test_shodaninjector_build_targets_from_assets_case_hostname(self, m_api):
        config = MagicMock()
        helper = MagicMock()

        injector = module.ShodanInjector(config=config, helper=helper)

        selector_property = "hostname"
        targets = {
            "assets": [],
            "asset_ids": [],
            "ips": [],
            "hostnames": [],
            "seen_ips": [],
        }
        asset_zero = {
            "asset_id": "asset-zero-id",
            "asset_hostname": "asset.hostname.local",
        }
        asset_one = {
            "asset_id": "asset-one-id",
            "asset_hostname": "endpoint.hostname.local",
        }
        assets = [asset_zero, asset_one]

        injector._build_targets_from_assets(selector_property, targets, assets)

        self.assertEqual(targets["asset_ids"], ["asset-zero-id", "asset-one-id"])
        self.assertEqual(
            targets["hostnames"], ["asset.hostname.local", "endpoint.hostname.local"]
        )
        self.assertEqual(
            targets["assets"],
            [
                {
                    "asset_id": "asset-zero-id",
                    "asset_hostname": "asset.hostname.local",
                    "asset_ips": [],
                    "asset_seen_ip": None,
                },
                {
                    "asset_id": "asset-one-id",
                    "asset_hostname": "endpoint.hostname.local",
                    "asset_ips": [],
                    "asset_seen_ip": None,
                },
            ],
        )

    def test_shodaninjector_build_targets_from_assets_case_local_ip(self, m_api):
        config = MagicMock()
        helper = MagicMock()

        injector = module.ShodanInjector(config=config, helper=helper)

        selector_property = "local_ip"
        targets = {
            "assets": [],
            "asset_ids": [],
            "ips": [],
            "hostnames": [],
            "seen_ips": [],
        }
        asset_zero = {
            "asset_id": "asset-zero-id",
            "asset_ips": ["1.2.3.4"],
        }
        asset_one = {
            "asset_id": "asset-one-id",
            "asset_ips": ["5.6.7.8"],
        }
        assets = [asset_zero, asset_one]

        injector._build_targets_from_assets(selector_property, targets, assets)

        self.assertEqual(targets["asset_ids"], ["asset-zero-id", "asset-one-id"])
        self.assertEqual(targets["ips"], ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(
            targets["assets"],
            [
                {
                    "asset_id": "asset-zero-id",
                    "asset_hostname": None,
                    "asset_ips": ["1.2.3.4"],
                    "asset_seen_ip": None,
                },
                {
                    "asset_id": "asset-one-id",
                    "asset_hostname": None,
                    "asset_ips": ["5.6.7.8"],
                    "asset_seen_ip": None,
                },
            ],
        )

    def test_shodaninjector_build_targets_from_assets_case_seen_ip(self, m_api):
        config = MagicMock()
        helper = MagicMock()

        injector = module.ShodanInjector(config=config, helper=helper)

        selector_property = "seen_ip"
        targets = {
            "assets": [],
            "asset_ids": [],
            "ips": [],
            "hostnames": [],
            "seen_ips": [],
        }
        asset_zero = {
            "asset_id": "asset-zero-id",
            "asset_seen_ip": "1.2.3.4",
        }
        asset_one = {
            "asset_id": "asset-one-id",
            "asset_seen_ip": "5.6.7.8",
        }
        assets = [asset_zero, asset_one]

        injector._build_targets_from_assets(selector_property, targets, assets)

        self.assertEqual(targets["asset_ids"], ["asset-zero-id", "asset-one-id"])
        self.assertEqual(targets["seen_ips"], ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(
            targets["assets"],
            [
                {
                    "asset_id": "asset-zero-id",
                    "asset_hostname": None,
                    "asset_ips": [],
                    "asset_seen_ip": "1.2.3.4",
                },
                {
                    "asset_id": "asset-one-id",
                    "asset_hostname": None,
                    "asset_ips": [],
                    "asset_seen_ip": "5.6.7.8",
                },
            ],
        )

    def test_shodaninjector_execution_manual_without_property_selector(self, m_api):
        """#597: a manual-target inject carries no target_property_selector (the
        contract makes it mandatory only for assets and asset groups); the
        execution defaults it to automatic instead of raising KeyError."""
        config = MagicMock()
        helper = MagicMock()
        m_api.return_value.process_shodan_search.return_value = ([], {})

        injector = module.ShodanInjector(config=config, helper=helper)
        injector._prepare_output_message = MagicMock(return_value="message")
        injector.findings_parser = MagicMock()
        injector.findings_parser.parse.return_value = {}

        inject_content = {
            "target_selector": "manual",
            "hostname": "example.com",
            "auto_create_assets": False,
        }
        data = {
            "injection": {
                "inject_injector_contract": {
                    "convertedContent": {
                        "contract_id": module.ShodanContractId.DOMAIN_DISCOVERY.value
                    }
                },
                "inject_content": inject_content,
            },
        }

        with patch.object(
            injector, "_normalize_input_data", wraps=injector._normalize_input_data
        ) as m_normalize:
            output_structured, output_message = injector._shodan_execution(data)

        m_normalize.assert_called_once_with(
            data,
            inject_content,
            "manual",
            module.DEFAULT_TARGET_PROPERTY_SELECTOR,
        )
        self.assertEqual(module.DEFAULT_TARGET_PROPERTY_SELECTOR, "automatic")
        normalized = m_api.return_value.process_shodan_search.call_args.args[0]
        self.assertEqual(normalized.targets.selector_key, "manual")
        self.assertEqual(
            normalized.inject_content.target_property_selector, "automatic"
        )
        self.assertEqual(normalized.inject_content.hostname, ["example.com"])
        self.assertEqual(output_structured, {})
        self.assertEqual(output_message, "message")

    def test_shodaninjector_readable_error_names_the_missing_field(self, m_api):
        err = KeyError(module.InjectorKey.TARGET_SELECTOR_KEY)

        message = module.ShodanInjector._readable_error(err)

        self.assertEqual(
            message,
            f"{module.LOG_PREFIX} - The inject content is missing the field"
            " 'target_selector'.",
        )
        self.assertNotIn("<InjectorKey", message)

    def test_shodaninjector_readable_error_keeps_type_and_detail(self, m_api):
        self.assertEqual(
            module.ShodanInjector._readable_error(ValueError("bad hostname")),
            f"{module.LOG_PREFIX} - ValueError: bad hostname",
        )
        self.assertEqual(
            module.ShodanInjector._readable_error(RuntimeError()),
            f"{module.LOG_PREFIX} - RuntimeError: RuntimeError()",
        )

    def test_shodaninjector_process_message_error_trace_is_readable(self, m_api):
        config = MagicMock()
        helper = MagicMock()
        injector = module.ShodanInjector(config=config, helper=helper)
        data = {"injection": {"inject_id": "inject-id", "inject_content": {}}}

        injector.process_message(data)

        callback_data = helper.api.inject.execution_callback.call_args.kwargs["data"]
        self.assertEqual(callback_data["execution_status"], "ERROR")
        self.assertEqual(
            callback_data["execution_message"],
            f"{module.LOG_PREFIX} - The inject content is missing the field"
            " 'target_selector'.",
        )
