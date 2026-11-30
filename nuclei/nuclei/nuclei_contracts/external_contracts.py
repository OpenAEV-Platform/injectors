import hashlib
import json
import re
import sched
import subprocess
import time
import traceback
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from multiprocessing import Process
from typing import Any, Dict, List, Optional, Tuple

import requests
from pyoaev.apis.inputs.search import (
    Filter,
    FilterGroup,
    InjectorContractSearchPaginationInput,
)
from pyoaev.client import OpenAEV
from pyoaev.contracts.contract_config import (
    Contract,
    ContractReferencedCredential,
    ContractText,
)
from pyoaev.contracts.contract_utils import ContractCardinality
from pyoaev.credential.types import CredentialType
from pyoaev.security_domain.types import SecurityDomains
from pyoaev.utils import setup_logging_config

from nuclei.helpers.nuclei_process import NucleiProcess
from nuclei.helpers.template_analysis import (
    CREDENTIAL_VARIABLES,
    TemplateAnalysis,
    analyze_template_file,
    resolve_template_path,
)
from nuclei.nuclei_contracts.nuclei_contracts import NucleiContracts

# Contract field holding the value of a template variable other than the
# credentials: "var_<name>", passed to Nuclei as -var <name>=<value>.
TEMPLATE_VARIABLE_FIELD_PREFIX = "var_"

# Key added to ``injector_contract_content``: the fingerprint of everything this
# injector sent for the contract. The platform keeps it with the contract and
# returns it in the search output, so the next run (or the next process) can tell
# an unchanged contract from a changed one without any memory of its own.
CONTRACT_FINGERPRINT_KEY = "contract_fingerprint"

# Part of the hash. Bump it to force one update of every contract at the next
# upgrade: it covers the shape of the payload (also moved by the hash itself) and
# the changes on the platform side that the hash cannot see, for instance how the
# platform stores or reads what the injector sends.
CONTRACT_FINGERPRINT_VERSION = "1"

# Day (ISO, UTC) on which the fingerprint was stamped. Not part of the hash. The
# fingerprint proves what was sent, not what the platform holds (a manual edit, a
# migration of the content or a vulnerability missing at that time leave a stale
# stamp), so a contract is sent again once its stamp is older than a maximum age.
CONTRACT_STAMP_KEY = "contract_fingerprint_at"

# Each contract is sent again every 7 to 13 days: 7 days plus a share of 0 to 6
# days that is stable for a contract (derived from its external id), so the
# stamps written on the day of a rollout do not all expire on the same day.
CONTRACT_REFRESH_BASE_DAYS = 7
CONTRACT_REFRESH_SPREAD_DAYS = 7

# What the platform puts in its messages and that differs from one contract to
# the next: removed so that the same refusal on many contracts is one reason.
_EXTERNAL_ID_IN_MESSAGE = re.compile(r"external-injector-contract_[\w.\-]+")
_UUID_IN_MESSAGE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_ID_IN_MESSAGE = re.compile(r"\b[0-9a-fA-F]{40}\b")

# Payload keys that name the contract or the injector instead of describing the
# contract: they are the same for a given template, or differ between a create and
# an update, and must not move the fingerprint.
_FINGERPRINT_IDENTITY_KEYS = {"contract_id", "external_contract_id", "injector_id"}

# The search returns the content of each contract (not only its id), so the page
# is larger than the old id-only pages: fewer requests for the same contracts.
CONTRACTS_PAGE_SIZE = 100


@dataclass
class NucleiTemplateContract(Contract):
    """A CVE contract with what its template needs and does, readable by any
    client of the injector contract API in ``injector_contract_content``."""

    template_metadata: Optional[Dict[str, Any]] = field(default=None)


def template_variable_field(name: str) -> str:
    return TEMPLATE_VARIABLE_FIELD_PREFIX + name


class ExternalContractsScheduler:
    def __init__(
        self,
        api_client: OpenAEV,
        injector_id: str,
        period: int,
        logger,
        templates_lock=None,
        template_update_timeout=None,
    ):
        self.scheduler = sched.scheduler(time.time, time.sleep)
        self.manager = ExternalContractsManager(
            api_client,
            injector_id,
            logger,
            templates_lock=templates_lock,
            template_update_timeout=template_update_timeout,
        )
        self._period = period

    def start(self):
        self.scheduler.enter(
            delay=0,
            priority=1,
            action=self.__schedule,
            argument=(self.scheduler, self.manager.spawn_process, self._period),
        )
        self.scheduler.run()

    def __schedule(self, scheduler, callback, delay):
        callback()
        scheduler.enter(
            delay=delay,
            priority=1,
            action=self.__schedule,
            argument=(scheduler, callback, delay),
        )


class ExternalContractsManager:
    def __init__(
        self,
        api_client: OpenAEV,
        injector_id: str,
        logger,
        templates_lock=None,
        template_update_timeout=None,
    ):
        self._api_client = api_client
        self._injector_id = injector_id
        self._logger = logger
        # TemplateAccessLock shared with the scan path (fork-inherited through
        # forkserver by the child process spawn_process creates).
        # None means "no coordination" (unit tests / standalone use).
        self._templates_lock = templates_lock
        # Hard ceiling for the update subprocess so a hung refresh cannot hold
        # the writer lock (and block every scan) forever. None means no ceiling.
        self._template_update_timeout = template_update_timeout

    def spawn_process(self):
        process = Process(target=self.manage_contracts)
        process.start()
        process.join()

    def manage_contracts(self):
        # unfortunately, need to reenable module-level configs in spawned process
        setup_logging_config(self._logger.log_level, self._logger.json_logging)

        self._logger.info("Start maintaining external contracts in the background...")
        self._update_templates()
        cve_templates_metadata = self.fetch_nuclei_cve_templates_list()
        # keyed by external id: one lookup per template instead of a scan of the list
        current_contracts: Dict[str, Dict[str, Any]] = {}
        # a second contract with the same external id has no template of its own:
        # it is a leftover, deleted like a contract whose template is gone
        duplicates: List[Dict[str, Any]] = []
        for contract in self.fetch_all_current_contracts():
            external_id = contract["injector_contract_external_id"]
            if external_id in current_contracts:
                duplicates.append(contract)
            else:
                current_contracts[external_id] = contract

        created = updated = unchanged = deleted = 0
        # (action, reason) -> external ids that failed, logged once per run
        refused: Dict[Tuple[str, str], List[str]] = {}

        for template in cve_templates_metadata:
            external_id = self.theoretical_external_id(template)
            contract = current_contracts.pop(external_id, None)
            creating = contract is None
            try:
                payload, fingerprint = self._contract_payload(
                    str(uuid.uuid4()) if creating else contract["injector_contract_id"],
                    template,
                    create=creating,
                )
            except Exception as e:
                self._record_failure(refused, "prepare", external_id, e)
                continue

            if creating:
                try:
                    self._logger.info(
                        "Creating external contract: {}".format(external_id)
                    )
                    self._api_client.injector_contract.create(payload)
                    created += 1
                except Exception as e:
                    self._record_failure(refused, "create", external_id, e)
                continue

            if self._is_up_to_date(contract, fingerprint):
                # what the platform holds was sent by this very code for this very
                # template, not long ago: sending it again would only make the
                # platform rewrite the contract and re-index everything that uses it
                unchanged += 1
                continue
            try:
                self._logger.info("Updating external contract: {}".format(external_id))
                self._api_client.injector_contract.update(external_id, payload)
                updated += 1
            except Exception as e:
                self._record_failure(refused, "update", external_id, e)

        # whatever is left has no template any more
        leftovers = [(external_id, external_id) for external_id in current_contracts]
        # a duplicate shares its external id with the contract kept: name it by
        # its own platform id, so that the contract kept is not the one deleted
        leftovers += [
            (
                contract["injector_contract_external_id"],
                contract.get("injector_contract_id")
                or contract["injector_contract_external_id"],
            )
            for contract in duplicates
        ]
        for external_id, delete_key in leftovers:
            try:
                self._logger.info("Deleting external contract: {}".format(external_id))
                self._api_client.injector_contract.delete(delete_key)
                deleted += 1
            except Exception as e:
                self._record_failure(refused, "delete", external_id, e)

        self._log_refusals(refused)
        self._logger.info(
            "Done maintaining external contracts in the background: "
            "{} created, {} updated, {} unchanged, {} deleted, {} failed.".format(
                created,
                updated,
                unchanged,
                deleted,
                sum(len(ids) for ids in refused.values()),
            )
        )

    def _record_failure(self, refused, action, external_id, error):
        """Keep the contract under the reason of its failure, once the parts that
        differ from one contract to the next are taken out of the platform message
        (the platform names what it could not find in the first line, for instance
        "Missing attack patterns: T1595.002")."""
        lines = str(error).strip().splitlines()
        reason = lines[0] if lines else type(error).__name__
        reason = _EXTERNAL_ID_IN_MESSAGE.sub("<external id>", reason)
        reason = _UUID_IN_MESSAGE.sub("<id>", reason)
        reason = _HEX_ID_IN_MESSAGE.sub("<id>", reason)
        refused.setdefault((action, reason[:300]), []).append(external_id)
        # the one line per reason below does not carry the detail of each contract
        self._logger.debug(
            "Failed to {} external contract {}: {!r}\n{}".format(
                action,
                external_id,
                error,
                "".join(
                    traceback.format_exception(type(error), error, error.__traceback__)
                ),
            )
        )

    def _log_refusals(self, refused):
        """One line per distinct reason, whatever the number of contracts it hit:
        the same missing reference on every template is one problem to fix, not
        one error per template."""
        for (action, reason), external_ids in refused.items():
            if action == "prepare":
                # raised here, before anything was sent
                message = "Could not build {} external contract(s) to send: {}"
                args = (len(external_ids), reason)
            else:
                message = "The platform refused to {} {} external contract(s): {}"
                args = (action, len(external_ids), reason)
            self._logger.error(
                (message + " (first: {}, last: {})").format(
                    *args, external_ids[0], external_ids[-1]
                )
            )

    def make_contract_create(self, contract_id, template):
        return self._contract_payload(contract_id, template, create=True)[0]

    def make_contract_update(self, contract_id, template):
        return self._contract_payload(contract_id, template, create=False)[0]

    def _contract_payload(
        self, contract_id, template, create: bool
    ) -> Tuple[Dict[str, Any], str]:
        """The input to send for a template, with its fingerprint stored in the
        content, and the fingerprint."""
        contract = self._make_contract(contract_id, template)
        payload = (
            contract.to_contract_add_input(self._injector_id)
            if create
            else contract.to_contract_update_input()
        )
        content = json.loads(payload["contract_content"])
        fingerprint = self._fingerprint(payload, content)
        content[CONTRACT_FINGERPRINT_KEY] = fingerprint
        # next to the fingerprint, outside of it: a new day is not a new contract
        content[CONTRACT_STAMP_KEY] = self._today().isoformat()
        payload["contract_content"] = json.dumps(content)
        return payload, fingerprint

    @staticmethod
    def _fingerprint(payload: Dict[str, Any], content: Dict[str, Any]) -> str:
        """Hash of everything sent for a contract: labels, attack patterns,
        vulnerabilities, domains, platforms and the whole content. It is computed
        from the generated payload, not from the template file, so it also moves
        when this injector changes the shape of its contracts."""
        described = {
            key: value
            for key, value in payload.items()
            if key not in _FINGERPRINT_IDENTITY_KEYS and key != "contract_content"
        }
        described["contract_content"] = {
            key: value for key, value in content.items() if key != "contract_id"
        }
        canonical = json.dumps(
            [CONTRACT_FINGERPRINT_VERSION, described],
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _today() -> date:
        return datetime.now(timezone.utc).date()

    @staticmethod
    def _stored_content(contract: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The content the platform holds for a contract, None when the search did
        not return it or it cannot be read."""
        raw_content = contract.get("injector_contract_content")
        if not isinstance(raw_content, str):
            return None
        try:
            content = json.loads(raw_content)
        except ValueError:
            return None
        return content if isinstance(content, dict) else None

    @classmethod
    def _stored_fingerprint(cls, contract: Dict[str, Any]) -> Optional[str]:
        """The fingerprint the platform holds for a contract, None when there is
        none (contract sent before fingerprints existed) or the content cannot be
        read: both mean "send it again"."""
        content = cls._stored_content(contract)
        return content.get(CONTRACT_FINGERPRINT_KEY) if content else None

    @staticmethod
    def refresh_period_days(external_id: str) -> int:
        """Days after which a contract is sent again: 7 to 13, stable for a given
        external id (a hash, not hash(): that one changes with each process)."""
        share = int(hashlib.sha256(external_id.encode("utf-8")).hexdigest(), 16)
        return CONTRACT_REFRESH_BASE_DAYS + share % CONTRACT_REFRESH_SPREAD_DAYS

    def _is_up_to_date(self, contract: Dict[str, Any], fingerprint: str) -> bool:
        """The platform holds what this code would send, and was sent it recently
        enough. A missing, unreadable or future stamp means send it again."""
        content = self._stored_content(contract)
        if not content or content.get(CONTRACT_FINGERPRINT_KEY) != fingerprint:
            return False
        try:
            stamped_on = date.fromisoformat(content[CONTRACT_STAMP_KEY])
        except (KeyError, TypeError, ValueError):
            return False
        age = (self._today() - stamped_on).days
        period = self.refresh_period_days(contract["injector_contract_external_id"])
        return 0 <= age < period

    def _analyze(self, template) -> Optional[TemplateAnalysis]:
        try:
            return analyze_template_file(
                resolve_template_path(template.get("file_path"))
            )
        except Exception as e:  # never let one template stop the maintenance
            self._logger.error(
                "Could not analyse template {}: {}".format(template.get("ID"), e)
            )
            return None

    @staticmethod
    def _input_fields(analysis: Optional[TemplateAnalysis]):
        """The inputs a template needs: one credential reference (username and
        password, resolved as a secret at execution) and one text field per other
        variable."""
        if analysis is None:
            return []
        fields = []
        if analysis.needs_credentials:
            fields.append(
                ContractReferencedCredential(
                    label=(
                        "Credentials of the target application (required: the "
                        "template logs in before testing)"
                    ),
                    credential_reference_type=CredentialType.IDENTITY,
                    cardinality=ContractCardinality.One,
                )
            )
        for name in analysis.variables:
            if name in CREDENTIAL_VARIABLES:
                continue
            fields.append(
                ContractText(
                    key=template_variable_field(name),
                    label="Template variable {} (required, -var)".format(name),
                    mandatory=False,
                )
            )
        return fields

    def _make_contract(self, contract_id: str, template):
        config = NucleiContracts.base_contract_config()
        analysis = self._analyze(template)
        fields = (
            NucleiContracts.core_contract_fields()
            + self._input_fields(analysis)
            + [
                ContractText(
                    key="template",
                    label="Manual template path (-t)",
                    mandatory=False,
                    defaultValue=[template["file_path"]],
                )
            ]
            + [
                ContractText(
                    key="options",
                    label="Options",
                    mandatory=False,
                )
            ]
            + [NucleiContracts.scan_timeout_field()]
        )
        outputs = NucleiContracts.core_outputs()
        base = NucleiContracts.build_contract(
            contract_id,
            self.theoretical_external_id(template),
            config,
            fields,
            outputs,
            template["ID"],
            template["ID"],
            [SecurityDomains.NETWORK.value],
        )
        contract = base
        if analysis is not None:
            # Unreadable template (not on disk yet): the plain contract, unchanged.
            contract = NucleiTemplateContract(
                **{name: getattr(base, name) for name in base.__dataclass_fields__},
                template_metadata=analysis.to_metadata(),
            )
        contract.add_vulnerability(template["ID"])
        return contract

    def external_id_prefix(self):
        return "external-injector-contract_{}".format(self._injector_id)

    def theoretical_external_id(self, cve_template_metadata):
        return "{}_{}".format(self.external_id_prefix(), cve_template_metadata["ID"])

    def fetch_nuclei_cve_templates_list(self):
        response = requests.Session().get(
            "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/refs/heads/main/cves.json"
        )
        response.raise_for_status()
        # response is not json, but a file with one serialised json object per line
        return [json.loads(line) for line in response.iter_lines()]

    def fetch_all_current_contracts(self):
        contracts = []

        current_page = 0
        last = False

        while not last:
            page = self.get_page_of_contracts(page_number=current_page)
            contracts.extend(
                [
                    contract
                    for contract in page["content"]
                    # filter out any contract not found to have been created by this process
                    # we could not do this via API since injector_contract_external_id should
                    # not be exposed as a filter
                    if str(contract["injector_contract_external_id"]).startswith(
                        self.external_id_prefix()
                    )
                ]
            )
            last = page["last"]
            current_page += 1

        return contracts

    def get_page_of_contracts(self, page_number=0):
        search_input = InjectorContractSearchPaginationInput(
            page_number,
            CONTRACTS_PAGE_SIZE,
            FilterGroup(
                "and",
                [
                    Filter(
                        "injector_contract_injectors", "and", "eq", [self._injector_id]
                    ),
                ],
            ),
            # full details: the page carries the content, where the fingerprint is
            include_full_details=True,
        )

        return self._api_client.injector_contract.search(search_input)

    def _update_templates(self):
        # The refresh rewrites the shared templates directory in place while
        # scans read it from the main process. Take the writer side of the
        # shared lock so the rewrite waits for in-flight scans and blocks new
        # ones - a scan must never see a half-written template tree.
        self._logger.info("Updating templates...")
        try:
            if self._templates_lock is not None:
                with self._templates_lock.write():
                    NucleiProcess.nuclei_update_templates(
                        timeout=self._template_update_timeout
                    )
            else:
                NucleiProcess.nuclei_update_templates(
                    timeout=self._template_update_timeout
                )
            self._logger.info("Templates updated successfully.")
        except subprocess.TimeoutExpired as e:
            # A hung refresh must not hold the writer lock forever: the context
            # manager above releases it as this unwinds, so later scans (readers)
            # are not blocked behind a stuck update. Degrade to best-effort - the
            # templates already on disk (bundled or from a prior refresh) are used.
            self._logger.error(f"Template update timed out and was terminated: {e}")
        except subprocess.CalledProcessError as e:
            self._logger.error(f"Template update failed: {e}")
