import json
import os
import tempfile
import unittest
from datetime import date, timedelta
from test.helpers.test_template_analysis import (
    AUTHENTICATED_TEMPLATE,
    READ_ONLY_TEMPLATE,
)
from types import SimpleNamespace
from unittest import mock
from unittest.mock import MagicMock

from pyoaev.exceptions import (
    OpenAEVCreateError,
    OpenAEVDeleteError,
    OpenAEVUpdateError,
)

from nuclei.helpers.nuclei_process import NucleiProcess
from nuclei.nuclei_contracts import external_contracts
from nuclei.nuclei_contracts.external_contracts import (
    CONTRACT_FINGERPRINT_KEY,
    CONTRACT_REFRESH_BASE_DAYS,
    CONTRACT_REFRESH_SPREAD_DAYS,
    CONTRACT_STAMP_KEY,
    ExternalContractsManager,
)
from nuclei.nuclei_contracts.nuclei_contracts import NucleiContracts

INJECTOR_ID = "injector-1"
PREFIX = "external-injector-contract_{}_".format(INJECTOR_ID)
MISSING_ATTACK_PATTERN = "Missing attack patterns: T1595.002"
PINNED_FINGERPRINT = "2df4758cdc2e5b1acafb5c3fd83acac5fb16082fc0b3a66b166041899a503c33"


class FakePlatform:
    """The part of the platform the maintenance talks to: what it stores for each
    contract, what the full search returns, and the calls received. It lives
    outside the manager, so a new manager over the same platform is a restart of
    the injector."""

    FOREIGN_IDS = (
        "external-injector-contract_other-injector_CVE-2024-0001",
        "builtin-contract-without-external-id",
        None,
    )

    def __init__(self, known_attack_patterns=("T1595.002",)):
        self.known_attack_patterns = set(known_attack_patterns)
        self.stored = {}  # external id -> row of the search output
        # rows of the search output that are not ours: another injector, a
        # contract without external id. The search returns them to the code, which
        # must leave them alone.
        self.foreign = []
        # second rows of an external id already stored
        self.duplicates = []
        self.creates = []
        self.updates = []
        self.deletes = []
        self.searches = []
        self.fail_updates_with = None
        self.update_errors = {}  # external id -> message
        self.delete_errors = {}  # external id -> message
        self.injector_contract = SimpleNamespace(
            search=self._search,
            create=self._create,
            update=self._update,
            delete=self._delete,
        )

    def add_foreign_rows(self):
        for i, external_id in enumerate(self.FOREIGN_IDS):
            self.foreign.append(
                {
                    "injector_contract_id": "foreign-{}".format(i),
                    "injector_contract_external_id": external_id,
                    "injector_contract_content": "{}",
                }
            )

    def add_duplicate_of(self, external_id):
        row = dict(self.stored[external_id])
        row["injector_contract_id"] = "duplicate-of-" + row["injector_contract_id"]
        self.duplicates.append(row)

    def _search(self, search_input):
        self.searches.append(search_input)
        rows = list(self.stored.values()) + self.duplicates + self.foreign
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
        if external_id in self.update_errors:
            raise OpenAEVUpdateError(self.update_errors[external_id], response_code=500)
        self.stored[external_id]["injector_contract_content"] = payload[
            "contract_content"
        ]

    def _delete(self, identifier):
        self.deletes.append(identifier)
        if identifier in self.delete_errors:
            raise OpenAEVDeleteError(self.delete_errors[identifier], response_code=404)
        for row in self.duplicates:
            if row["injector_contract_id"] == identifier:
                self.duplicates.remove(row)
                return
        del self.stored[identifier]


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
        self.today = date(2026, 3, 2)
        self.enterContext(
            mock.patch.object(
                ExternalContractsManager, "_today", lambda _manager: self.today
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
            "0 created, 0 updated, 2 unchanged, 0 deleted, 0 failed."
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

    def test_fingerprint_and_its_stamp_are_the_only_keys_added_to_the_content(self):
        self._set_template("CVE-2024-0001")
        manager = ExternalContractsManager(None, INJECTOR_ID, self.logger)
        template = {"ID": "CVE-2024-0001", "file_path": "CVE-2024-0001.yaml"}

        stamped = manager.make_contract_create("id", template)
        plain = manager._make_contract("id", template).to_contract_add_input(
            INJECTOR_ID
        )

        content = json.loads(stamped["contract_content"])
        fingerprint = content.pop(CONTRACT_FINGERPRINT_KEY)
        self.assertEqual(content.pop(CONTRACT_STAMP_KEY), "2026-03-02")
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
            "0 created, 0 updated, 0 unchanged, 0 deleted, 4 failed."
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

    # -- self-heal: a contract is sent again once its stamp is old --

    def _period(self, template_id):
        return ExternalContractsManager.refresh_period_days(PREFIX + template_id)

    def test_contract_stamped_recently_is_skipped(self):
        self._set_template("CVE-2024-0001")
        self._run()
        self._reset_calls()

        self.today += timedelta(days=self._period("CVE-2024-0001") - 1)
        self._run()

        self.assertEqual(self._counts(), (0, 0, 0))

    def test_contract_past_its_max_age_is_updated_exactly_once(self):
        self._set_template("CVE-2024-0001")
        self._run()
        self._reset_calls()

        self.today += timedelta(days=self._period("CVE-2024-0001"))
        self._run()
        self.assertEqual(self._counts(), (0, 1, 0))
        self.assertEqual(
            self._stored_content("CVE-2024-0001")[CONTRACT_STAMP_KEY],
            self.today.isoformat(),
        )

        self._reset_calls()
        self._run()  # stamped again: left alone until the next period
        self.assertEqual(self._counts(), (0, 0, 0))

    def test_refresh_period_is_bounded_and_deterministic(self):
        low = CONTRACT_REFRESH_BASE_DAYS
        high = CONTRACT_REFRESH_BASE_DAYS + CONTRACT_REFRESH_SPREAD_DAYS - 1
        self.assertEqual((low, high), (7, 13))
        periods = [
            ExternalContractsManager.refresh_period_days(
                "{}CVE-2024-{:04d}".format(PREFIX, i)
            )
            for i in range(300)
        ]
        self.assertTrue(all(low <= p <= high for p in periods))
        # spread over the whole range, so the rollout day does not expire at once
        self.assertEqual(set(periods), set(range(low, high + 1)))
        again = [
            ExternalContractsManager.refresh_period_days(
                "{}CVE-2024-{:04d}".format(PREFIX, i)
            )
            for i in range(300)
        ]
        self.assertEqual(periods, again)
        # a sha256 share, not hash(): the same value in every process
        self.assertEqual(
            ExternalContractsManager.refresh_period_days(PREFIX + "CVE-2024-0001"), 11
        )

    def test_missing_unreadable_or_future_stamp_means_resend(self):
        for label, stamp in (
            ("missing", None),
            ("garbage", "yesterday"),
            ("empty", ""),
            ("not a string", 20260302),
            ("in the future", (self.today + timedelta(days=1)).isoformat()),
        ):
            with self.subTest(label):
                self.platform = FakePlatform()
                self.templates.clear()
                self._set_template("CVE-2024-0001")
                self._run()
                row = self.platform.stored[PREFIX + "CVE-2024-0001"]
                content = json.loads(row["injector_contract_content"])
                if stamp is None:
                    del content[CONTRACT_STAMP_KEY]
                else:
                    content[CONTRACT_STAMP_KEY] = stamp
                row["injector_contract_content"] = json.dumps(content)
                self._reset_calls()

                self._run()

                self.assertEqual(self._counts(), (0, 1, 0))

    def test_stamp_date_is_not_part_of_the_fingerprint(self):
        self._set_template("CVE-2024-0001")
        manager = ExternalContractsManager(None, INJECTOR_ID, self.logger)
        template = {"ID": "CVE-2024-0001", "file_path": "CVE-2024-0001.yaml"}

        first_payload, first = manager._contract_payload("id", template, False)
        self.today += timedelta(days=30)
        second_payload, second = manager._contract_payload("id", template, False)

        self.assertEqual(first, second)
        self.assertNotEqual(
            first_payload["contract_content"], second_payload["contract_content"]
        )

    def test_pinned_fingerprint(self):
        # Changing this value means a deliberate full resync: every contract of
        # every tenant is updated once at the next upgrade. If it moves without
        # you meaning to change what the contracts say, the hash is not stable.
        manager = ExternalContractsManager(None, INJECTOR_ID, self.logger)
        template = {"ID": "CVE-2024-0001", "file_path": "not-on-disk.yaml"}

        _, fingerprint = manager._contract_payload("id", template, False)

        self.assertEqual(fingerprint, PINNED_FINGERPRINT)

    # -- contracts that are not ours --

    def test_rows_of_other_injectors_are_never_touched(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        self._run()
        self.platform.add_foreign_rows()
        self._remove_template("CVE-2024-0002")
        self._set_template("CVE-2024-0001", AUTHENTICATED_TEMPLATE)
        self._reset_calls()

        self._run()

        self.assertEqual(self._counts(), (0, 1, 1))
        self.assertEqual(self.platform.deletes, [PREFIX + "CVE-2024-0002"])
        self.assertEqual(self.platform.updates[0][0], PREFIX + "CVE-2024-0001")
        self.assertEqual(len(self.platform.foreign), 3)

    # -- duplicates --

    def test_duplicate_of_an_external_id_is_deleted_and_the_other_kept(self):
        self._set_template("CVE-2024-0001")
        self._run()
        self.platform.add_duplicate_of(PREFIX + "CVE-2024-0001")
        self._reset_calls()

        self._run()

        self.assertEqual(self._counts(), (0, 0, 1))
        kept = self.platform.stored[PREFIX + "CVE-2024-0001"]["injector_contract_id"]
        # deleted by its own platform id: the external id would name the kept one
        self.assertEqual(self.platform.deletes, ["duplicate-of-" + kept])
        self.assertEqual(self.platform.duplicates, [])
        self.assertIn(PREFIX + "CVE-2024-0001", self.platform.stored)

    # -- failures --

    def test_failed_update_is_counted_logged_once_and_the_others_go_on(self):
        for template_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
            self._set_template(template_id)
        self._run()
        for template_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
            self._set_template(template_id, AUTHENTICATED_TEMPLATE)
        self.platform.update_errors[PREFIX + "CVE-2024-0002"] = "Update refused"
        self._reset_calls()
        self.logger.reset_mock()

        self._run()

        self.assertEqual(len(self.platform.updates), 3)
        errors = [c.args[0] for c in self.logger.error.call_args_list]
        self.assertEqual(len(errors), 1)
        self.assertIn("refused to update 1 external contract(s)", errors[0])
        self.assertIn("Update refused", errors[0])
        self.assertIn(PREFIX + "CVE-2024-0002", errors[0])
        self.logger.info.assert_any_call(
            "Done maintaining external contracts in the background: "
            "0 created, 2 updated, 0 unchanged, 0 deleted, 1 failed."
        )

    def test_failed_delete_is_counted_logged_once_and_the_others_go_on(self):
        for template_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
            self._set_template(template_id)
        self._run()
        for template_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
            self._remove_template(template_id)
        self.platform.delete_errors[PREFIX + "CVE-2024-0002"] = "Delete refused"
        self._reset_calls()
        self.logger.reset_mock()

        self._run()

        self.assertEqual(len(self.platform.deletes), 3)
        self.assertEqual(list(self.platform.stored), [PREFIX + "CVE-2024-0002"])
        errors = [c.args[0] for c in self.logger.error.call_args_list]
        self.assertEqual(len(errors), 1)
        self.assertIn("refused to delete 1 external contract(s)", errors[0])
        self.assertIn("Delete refused", errors[0])
        self.logger.info.assert_any_call(
            "Done maintaining external contracts in the background: "
            "0 created, 0 updated, 0 unchanged, 2 deleted, 1 failed."
        )

    def test_delete_not_found_on_several_contracts_is_one_log_line(self):
        for i in range(1, 4):
            self._set_template("CVE-2024-000{}".format(i))
        self._run()
        for i in range(1, 4):
            self._remove_template("CVE-2024-000{}".format(i))
            self.platform.delete_errors[PREFIX + "CVE-2024-000{}".format(i)] = (
                "Element not found: {}{} (contract {})".format(
                    PREFIX,
                    "CVE-2024-000{}".format(i),
                    "3f2c9d1e-7b1a-4c55-9a0e-00000000000{}".format(i),
                )
            )
        self.logger.reset_mock()

        self._run()

        errors = [c.args[0] for c in self.logger.error.call_args_list]
        self.assertEqual(len(errors), 1)
        self.assertIn("3 external contract(s)", errors[0])
        self.assertIn("Element not found: <external id> (contract <id>)", errors[0])
        # the detail of each contract is kept at debug
        debugs = [c.args[0] for c in self.logger.debug.call_args_list]
        for i in range(1, 4):
            self.assertTrue(
                any(
                    "Failed to delete external contract {}CVE-2024-000{}".format(
                        PREFIX, i
                    )
                    in message
                    for message in debugs
                )
            )

    def test_a_template_that_cannot_be_built_is_reported_as_local(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")
        original = ExternalContractsManager._make_contract

        def broken_for_first(manager, contract_id, template):
            if template["ID"] == "CVE-2024-0001":
                raise ValueError("cannot read the template")
            return original(manager, contract_id, template)

        with mock.patch.object(
            ExternalContractsManager, "_make_contract", broken_for_first
        ):
            self._run()

        self.assertEqual(self._counts(), (1, 0, 0))
        errors = [c.args[0] for c in self.logger.error.call_args_list]
        self.assertEqual(len(errors), 1)
        self.assertIn("Could not build 1 external contract(s)", errors[0])
        self.assertIn("cannot read the template", errors[0])
        self.assertNotIn("platform refused", errors[0])

    # -- paging --

    def test_paging_with_an_exact_multiple_of_the_page_size(self):
        for i in range(4):
            self._set_template("CVE-2024-000{}".format(i))
        self._run()
        self._reset_calls()
        self.platform.searches.clear()

        with mock.patch.object(external_contracts, "CONTRACTS_PAGE_SIZE", 2):
            self._run()

        self.assertEqual(self._counts(), (0, 0, 0))
        self.assertEqual([s.page for s in self.platform.searches], [0, 1])

    def test_empty_platform_is_one_search_and_one_create_per_template(self):
        self._set_template("CVE-2024-0001")
        self._set_template("CVE-2024-0002")

        self._run()

        self.assertEqual(len(self.platform.searches), 1)
        self.assertEqual(self._counts(), (2, 0, 0))

    def test_no_template_and_no_contract_sends_nothing(self):
        self._run()

        self.assertEqual(self._counts(), (0, 0, 0))
        self.logger.error.assert_not_called()


if __name__ == "__main__":
    unittest.main()
