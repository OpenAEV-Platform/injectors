import json
import os
import tempfile
import unittest
from test.helpers.test_template_analysis import (
    AUTHENTICATED_TEMPLATE,
    READ_ONLY_TEMPLATE,
)
from types import SimpleNamespace
from unittest import mock
from unittest.mock import MagicMock

from pyoaev.exceptions import OpenAEVCreateError, OpenAEVUpdateError

from nuclei.helpers.nuclei_process import NucleiProcess
from nuclei.nuclei_contracts import external_contracts
from nuclei.nuclei_contracts.external_contracts import (
    CONTRACT_FINGERPRINT_KEY,
    ExternalContractsManager,
)
from nuclei.nuclei_contracts.nuclei_contracts import NucleiContracts

INJECTOR_ID = "injector-1"
PREFIX = "external-injector-contract_{}_".format(INJECTOR_ID)
MISSING_ATTACK_PATTERN = "Missing attack patterns: T1595.002"


class FakePlatform:
    """The part of the platform the maintenance talks to: what it stores for each
    contract, what the full search returns, and the calls received. It lives
    outside the manager, so a new manager over the same platform is a restart of
    the injector."""

    def __init__(self, known_attack_patterns=("T1595.002",)):
        self.known_attack_patterns = set(known_attack_patterns)
        self.stored = {}  # external id -> row of the search output
        self.creates = []
        self.updates = []
        self.deletes = []
        self.searches = []
        self.fail_updates_with = None
        self.injector_contract = SimpleNamespace(
            search=self._search,
            create=self._create,
            update=self._update,
            delete=self._delete,
        )

    def _search(self, search_input):
        self.searches.append(search_input)
        rows = list(self.stored.values())
        start = search_input.page * search_input.size
        page = rows[start : start + search_input.size]
        full = search_input.include_full_details
        return {
            "content": [
                (
                    row
                    if full
                    else {
                        key: value
                        for key, value in row.items()
                        if key != "injector_contract_content"
                    }
                )
                for row in page
            ],
            "last": start + search_input.size >= len(rows),
        }

    def _create(self, payload):
        self.creates.append(payload)
        missing = set(payload["contract_attack_patterns_external_ids"]) - set(
            self.known_attack_patterns
        )
        if missing:
            raise OpenAEVCreateError(
                "Missing attack patterns: {}".format(", ".join(sorted(missing))),
                response_code=404,
            )
        self.stored[payload["external_contract_id"]] = {
            "injector_contract_id": payload["contract_id"],
            "injector_contract_external_id": payload["external_contract_id"],
            "injector_contract_content": payload["contract_content"],
        }

    def _update(self, external_id, payload):
        self.updates.append((external_id, payload))
        if self.fail_updates_with:
            raise OpenAEVUpdateError(self.fail_updates_with, response_code=500)
        self.stored[external_id]["injector_contract_content"] = payload[
            "contract_content"
        ]

    def _delete(self, external_id):
        self.deletes.append(external_id)
        del self.stored[external_id]

    def writes(self):
        return len(self.creates) + len(self.updates) + len(self.deletes)


class ExternalContractsSyncTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        os.environ["NUCLEI_TEMPLATES_DIR"] = self._dir.name
        self.addCleanup(self._dir.cleanup)
        self.addCleanup(os.environ.pop, "NUCLEI_TEMPLATES_DIR", None)
        self.enterContext(mock.patch.object(NucleiProcess, "nuclei_update_templates"))
        self.templates = {}
        self.enterContext(
            mock.patch(
                "requests.Session.get", side_effect=lambda *a, **k: self._listing()
            )
        )
        self.platform = FakePlatform()
        self.logger = MagicMock()
        self.logger.log_level = "INFO"
        self.logger.json_logging = False

    def _listing(self):
        response = MagicMock()
        response.iter_lines.return_value = [
            json.dumps({"ID": template_id, "file_path": template_id + ".yaml"})
            for template_id in self.templates
        ]
        return response

    def _set_template(self, template_id, text=READ_ONLY_TEMPLATE):
        with open(
            os.path.join(self._dir.name, template_id + ".yaml"), "w", encoding="utf-8"
        ) as f:
            f.write(text)
        self.templates[template_id] = text

    def _remove_template(self, template_id):
        del self.templates[template_id]

    def _run(self, platform=None, logger=None):
        """One run of a manager created from scratch, as after a restart."""
        manager = ExternalContractsManager(
            SimpleNamespace(
                injector_contract=(platform or self.platform).injector_contract
            ),
            INJECTOR_ID,
            logger or self.logger,
        )
        manager.manage_contracts()

    def _counts(self):
        return (
            len(self.platform.creates),
            len(self.platform.updates),
            len(self.platform.deletes),
        )

    def _reset_calls(self):
        self.platform.creates.clear()
        self.platform.updates.clear()
        self.platform.deletes.clear()

    def _stored_content(self, template_id):
        row = self.platform.stored[PREFIX + template_id]
        return json.loads(row["injector_contract_content"])

    # -- restart with nothing to change --

    def test_first_run_creates_one_contract_per_template(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")

        self._run()

        self.assertEqual(self._counts(), (2, 0, 0))
        self.assertEqual(
            sorted(c["external_contract_id"] for c in self.platform.creates),
            [PREFIX + "CVE-2024-0001", PREFIX + "CVE-2024-0002"],
        )

    def test_restart_without_template_change_sends_no_write(self):
        for template_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
            self._set_template(template_id)
        self._run()
        self._reset_calls()

        self._run()  # a new manager: nothing is carried over in memory
        self._run()

        self.assertEqual(self._counts(), (0, 0, 0))

    def test_restart_logs_how_many_contracts_were_left_alone(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        self._run()
        self.logger.reset_mock()

        self._run()

        self.logger.info.assert_any_call(
            "Done maintaining external contracts in the background: "
            "0 created, 0 updated, 2 unchanged, 0 deleted, 0 refused."
        )

    def test_unchanged_contracts_are_paged_with_their_content(self):
        for i in range(5):
            self._set_template("CVE-2024-000{}".format(i))
        self._run()
        self._reset_calls()
        self.platform.searches.clear()

        with mock.patch.object(external_contracts, "CONTRACTS_PAGE_SIZE", 2):
            self._run()

        self.assertEqual(self._counts(), (0, 0, 0))
        # 5 contracts, 2 per page
        self.assertEqual(len(self.platform.searches), 3)
        self.assertTrue(all(s.include_full_details for s in self.platform.searches))

    # -- changes --

    def test_changed_template_is_sent_as_exactly_one_update(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        self._run()
        self._reset_calls()

        # the template now logs in: the contract asks for credentials
        self._set_template("CVE-2024-0002", AUTHENTICATED_TEMPLATE)
        self._run()

        self.assertEqual(self._counts(), (0, 1, 0))
        self.assertEqual(self.platform.updates[0][0], PREFIX + "CVE-2024-0002")

        self._reset_calls()
        self._run()  # and it is not sent again
        self.assertEqual(self._counts(), (0, 0, 0))

    def test_update_keeps_the_platform_contract_id_and_the_fingerprint(self):
        self._set_template("CVE-2024-0001")
        self._run()
        platform_id = self.platform.stored[PREFIX + "CVE-2024-0001"][
            "injector_contract_id"
        ]
        self._set_template("CVE-2024-0001", AUTHENTICATED_TEMPLATE)

        self._run()

        content = self._stored_content("CVE-2024-0001")
        self.assertEqual(content["contract_id"], platform_id)
        self.assertRegex(content[CONTRACT_FINGERPRINT_KEY], r"^[0-9a-f]{64}$")

    def test_new_template_creates_exactly_one_contract(self):
        self._set_template("CVE-2024-0001")
        self._run()
        self._reset_calls()

        self._set_template("CVE-2024-0002")
        self._run()

        self.assertEqual(self._counts(), (1, 0, 0))
        self.assertEqual(
            self.platform.creates[0]["external_contract_id"], PREFIX + "CVE-2024-0002"
        )

    def test_removed_template_deletes_exactly_its_contract(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        self._run()
        self._reset_calls()

        self._remove_template("CVE-2024-0001")
        self._run()

        self.assertEqual(self._counts(), (0, 0, 1))
        self.assertEqual(self.platform.deletes, [PREFIX + "CVE-2024-0001"])

    def test_new_changed_and_removed_together(self):
        for template_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
            self._set_template(template_id)
        self._run()
        self._reset_calls()

        self._remove_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002", AUTHENTICATED_TEMPLATE)
        self._set_template("CVE-2024-0004")
        self._run()

        self.assertEqual(self._counts(), (1, 1, 1))

    def test_change_of_the_contract_shape_in_the_code_updates_every_contract(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        self._run()
        self._reset_calls()

        # same templates, but this version of the injector generates another contract
        original = NucleiContracts.scan_timeout_field

        def relabelled():
            field = original()
            field.label = "Scan time limit (s)"
            return field

        with mock.patch.object(NucleiContracts, "scan_timeout_field", relabelled):
            self._run()

        self.assertEqual(self._counts(), (0, 2, 0))

    def test_contract_without_fingerprint_is_updated_once(self):
        # contracts sent by a version of the injector that did not stamp them
        self._set_template("CVE-2024-0001")
        self._run()
        for row in self.platform.stored.values():
            content = json.loads(row["injector_contract_content"])
            del content[CONTRACT_FINGERPRINT_KEY]
            row["injector_contract_content"] = json.dumps(content)
        self._reset_calls()

        self._run()
        self.assertEqual(self._counts(), (0, 1, 0))

        self._reset_calls()
        self._run()
        self.assertEqual(self._counts(), (0, 0, 0))

    def test_unreadable_stored_content_is_updated(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        self._set_template("CVE-2024-0003")
        self._run()
        rows = self.platform.stored
        rows[PREFIX + "CVE-2024-0001"]["injector_contract_content"] = "not json"
        rows[PREFIX + "CVE-2024-0002"]["injector_contract_content"] = "[1, 2]"
        del rows[PREFIX + "CVE-2024-0003"]["injector_contract_content"]
        self._reset_calls()

        self._run()

        self.assertEqual(self._counts(), (0, 3, 0))

    def test_failed_update_is_retried_at_the_next_run(self):
        self._set_template("CVE-2024-0001")
        self._run()
        self._set_template("CVE-2024-0001", AUTHENTICATED_TEMPLATE)
        self.platform.fail_updates_with = "Internal Server Error"
        self._run()
        self._reset_calls()

        # nothing was stored, so the fingerprint on the platform is still the old one
        self.platform.fail_updates_with = None
        self._run()

        self.assertEqual(self._counts(), (0, 1, 0))

    # -- the fingerprint --

    def test_fingerprint_does_not_depend_on_the_contract_id(self):
        self._set_template("CVE-2024-0001")
        manager = ExternalContractsManager(None, INJECTOR_ID, self.logger)
        template = {"ID": "CVE-2024-0001", "file_path": "CVE-2024-0001.yaml"}

        _, created = manager._contract_payload("uuid-of-the-create", template, True)
        _, updated = manager._contract_payload("id-held-by-platform", template, False)

        self.assertEqual(created, updated)

    def test_fingerprint_differs_between_templates(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        manager = ExternalContractsManager(None, INJECTOR_ID, self.logger)

        _, first = manager._contract_payload(
            "id", {"ID": "CVE-2024-0001", "file_path": "CVE-2024-0001.yaml"}, False
        )
        _, second = manager._contract_payload(
            "id", {"ID": "CVE-2024-0002", "file_path": "CVE-2024-0002.yaml"}, False
        )

        self.assertNotEqual(first, second)

    def test_fingerprint_only_adds_one_key_to_the_content(self):
        self._set_template("CVE-2024-0001")
        manager = ExternalContractsManager(None, INJECTOR_ID, self.logger)
        template = {"ID": "CVE-2024-0001", "file_path": "CVE-2024-0001.yaml"}

        stamped = manager.make_contract_create("id", template)
        plain = manager._make_contract("id", template).to_contract_add_input(
            INJECTOR_ID
        )

        content = json.loads(stamped["contract_content"])
        fingerprint = content.pop(CONTRACT_FINGERPRINT_KEY)
        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
        self.assertEqual(content, json.loads(plain["contract_content"]))
        stamped["contract_content"] = plain["contract_content"]
        self.assertEqual(stamped, plain)

    # -- refused creations --

    def test_refused_creations_are_logged_once_with_the_missing_reference(self):
        platform = FakePlatform(known_attack_patterns=())
        for i in range(4):
            self._set_template("CVE-2024-000{}".format(i))

        self._run(platform=platform)

        self.assertEqual(len(platform.creates), 4)  # each template is still tried
        errors = [c.args[0] for c in self.logger.error.call_args_list]
        self.assertEqual(len(errors), 1)
        self.assertIn(MISSING_ATTACK_PATTERN, errors[0])
        self.assertIn("4 external contract(s)", errors[0])
        self.assertIn(PREFIX + "CVE-2024-0000", errors[0])
        self.assertIn(PREFIX + "CVE-2024-0003", errors[0])
        self.logger.info.assert_any_call(
            "Done maintaining external contracts in the background: "
            "0 created, 0 updated, 0 unchanged, 0 deleted, 4 refused."
        )

    def test_refusal_is_logged_again_at_each_run_but_once_per_run(self):
        platform = FakePlatform(known_attack_patterns=())
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")

        self._run(platform=platform)
        self._run(platform=platform)

        self.assertEqual(self.logger.error.call_count, 2)

    def test_creations_accepted_after_the_reference_exists(self):
        platform = FakePlatform(known_attack_patterns=())
        self._set_template("CVE-2024-0001")
        self._run(platform=platform)

        platform.known_attack_patterns.add("T1595.002")
        platform.creates.clear()
        self.logger.reset_mock()
        self._run(platform=platform)

        self.assertEqual(len(platform.creates), 1)
        self.logger.error.assert_not_called()
        self.assertIn(PREFIX + "CVE-2024-0001", platform.stored)

    def test_distinct_reasons_are_logged_separately(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        platform = FakePlatform()
        reasons = iter(
            ["Missing attack patterns: T1595.002", "Missing domain: Network"]
        )

        def refuse(payload):
            raise OpenAEVCreateError(next(reasons), response_code=404)

        platform.injector_contract.create = refuse

        self._run(platform=platform)

        errors = [c.args[0] for c in self.logger.error.call_args_list]
        self.assertEqual(len(errors), 2)
        self.assertIn("Missing attack patterns: T1595.002", errors[0])
        self.assertIn("Missing domain: Network", errors[1])

    def test_a_refusal_does_not_stop_the_other_templates(self):
        for template_id in ("CVE-2024-0001", "CVE-2024-0002"):
            self._set_template(template_id)
        platform = FakePlatform()
        original = platform._create

        def refuse_first(payload):
            if payload["external_contract_id"] == PREFIX + "CVE-2024-0001":
                raise OpenAEVCreateError(MISSING_ATTACK_PATTERN, response_code=404)
            original(payload)

        platform.injector_contract.create = refuse_first

        self._run(platform=platform)

        self.assertEqual(list(platform.stored), [PREFIX + "CVE-2024-0002"])


if __name__ == "__main__":
    unittest.main()
