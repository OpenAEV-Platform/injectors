import runpy
import sys
import time
from importlib import import_module
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

from netexec.openaev_netexec import OpenAEVNetExecInjector


class _Logger:
    def info(self, *args, **kwargs):
        return None

    def warning(self, *args, **kwargs):
        return None

    def error(self, *args, **kwargs):
        return None


def _inject_message():
    return {
        "injection": {
            "inject_id": "inj-1",
            "inject_injector_contract": {"injector_contract_id": "netexec_smb"},
            "inject_content": {
                "target_selector": "asset-groups",
                "target_property_selector": "hostname",
                "username": "alice",
                "expectations": [],
            },
        },
        "assetGroups": [{"asset_group_id": "g1", "asset_group_name": "Finance"}],
        "assets": [
            {
                "asset_id": "a1",
                "asset_name": "host1",
                "asset_hostname": "host1.example",
            }
        ],
    }


class AssetGroupExecutionMessageTest(TestCase):
    def test_import_preserves_existing_sdk_modules_and_finders(self):
        package = MagicMock()
        helpers = MagicMock()
        finders = sys.meta_path.copy()

        with patch.dict(sys.modules, {"pyoaev": package, "pyoaev.helpers": helpers}):
            runpy.run_path(__file__)
            self.assertIs(import_module("pyoaev"), package)
            self.assertIs(import_module("pyoaev.helpers"), helpers)
        self.assertEqual(sys.meta_path, finders)

    def test_asset_group_inject_reports_the_group_name(self):
        injector = OpenAEVNetExecInjector.__new__(OpenAEVNetExecInjector)
        callbacks = []

        class InjectApi:
            def execution_callback(self, **kwargs):
                callbacks.append(kwargs)

        injector.helper = SimpleNamespace(
            injector_logger=_Logger(),
            api=SimpleNamespace(inject=InjectApi()),
        )
        injector._pre_execution_compile = lambda targets: ({}, [])
        injector.parser = SimpleNamespace(
            parse=lambda *args, **kwargs: {"outputs": {}, "message": ""}
        )

        with (
            patch(
                "netexec.openaev_netexec.execute_netexec",
                return_value=("", "", 0),
            ),
            patch("netexec.openaev_netexec.send_per_target_traces"),
        ):
            injector.execute(time.time(), _inject_message())

        self.assertEqual(len(callbacks), 1)
        message = callbacks[0]["data"]["execution_message"]
        self.assertIn("Finance", message)
        self.assertIn("host1.example", message)
