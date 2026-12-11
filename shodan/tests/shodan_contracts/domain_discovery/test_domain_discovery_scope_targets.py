"""Domain Discovery fed by the scenario targets - Gherkin GWT Format.

A chained scenario sets the seed domain in its scope and gives it to the step
through the standard manual targets field (key ``targets``), or as an asset
when the domain matched an endpoint. The hostname field stays optional.
"""

import json
from unittest.mock import patch

import pytest

from shodan.contracts import ShodanContractId
from shodan.contracts.shodan_contracts import ShodanContracts
from shodan.models import MissingRequiredFieldError, NormalizeInputData
from shodan.services.client_api import ShodanClientAPI

USER_INFO = {"plan": "basic", "scan_credits": 1000, "query_credits": 1000}
SEARCH_RESPONSE = {
    "matches": [
        {
            "hostnames": ["www.filigran.io"],
            "ip_str": "93.184.216.34",
            "port": 443,
            "vulns": {},
        }
    ],
    "total": 1,
}

# --------
# Scenarios
# --------


@pytest.mark.parametrize(
    "hostname, targets, expected_queried, expected_skipped",
    [
        ("filigran.io", "example.com", ["filigran.io"], None),
        ("", "filigran.io", ["filigran.io"], None),
        (None, "filigran.io", ["filigran.io"], None),
        (
            "",
            "filigran.io, 1.2.3.4, 2001:db8::1",
            ["filigran.io"],
            ["1.2.3.4 (IP address)", "2001:db8::1 (IP address)"],
        ),
        (
            "",
            "filigran.io, WIN-SRV01",
            ["filigran.io"],
            ["WIN-SRV01 (not a domain name)"],
        ),
    ],
    ids=[
        "hostname_wins_over_targets",
        "empty_hostname_takes_targets",
        "missing_hostname_takes_targets",
        "ip_targets_are_skipped",
        "non_domain_targets_are_skipped",
    ],
)
def test_manual_domain_discovery_domains(
    shodan_injector, hostname, targets, expected_queried, expected_skipped
):
    """Scenarios: the domains queried in manual mode."""
    # Given: a manual domain discovery inject as the platform sends it
    normalize_input_data = _given_normalize_input_data(
        shodan_injector,
        _manual_content(hostname=hostname, targets=targets),
    )

    # When: the contract is executed
    results, urls = _when_execute(
        shodan_injector.shodan_client_api, normalize_input_data
    )

    # Then: only the expected domains are queried, as hostname and org filters
    assert results["targets"] == expected_queried  # noqa: S101
    assert len(urls) == len(expected_queried)  # noqa: S101
    for domain, url in zip(expected_queried, urls, strict=True):
        assert f"hostname:{domain},*.{domain}" in url  # noqa: S101
        assert f"org:{domain}" in url  # noqa: S101
    assert results.get("skipped_targets") == expected_skipped  # noqa: S101


def test_ip_only_targets_query_nothing(shodan_injector):
    """Scenario: targets made only of IP addresses query nothing."""
    # Given: the step got an IP of the scenario as its only target
    data = _message(_manual_content(hostname="", targets="1.2.3.4"))

    # When: the injector runs it
    with patch.object(
        shodan_injector.shodan_client_api,
        "_request_data",
        side_effect=_fake_request_data([]),
    ) as m_request:
        output_structured, output_message = shodan_injector._shodan_execution(data)

    # Then: Shodan is never searched and the message names the skipped IP
    searched = [
        c for c in m_request.call_args_list if "api-info" not in c.kwargs["url"]
    ]
    assert searched == []  # noqa: S101
    assert "1.2.3.4" in output_message  # noqa: S101
    assert "domain discovery queries domains only" in output_message  # noqa: S101
    assert "found_assets" not in output_structured  # noqa: S101


def test_assets_mode_queries_asset_hostname(shodan_injector):
    """Scenario: assets mode queries the hostname of the targeted asset."""
    # Given: the scenario matched the scope domain to an endpoint
    content = {
        "target_selector": "assets",
        "targets": "93.184.216.34",
        "auto_create_assets": False,
    }
    asset = {
        "asset_id": "asset-id",
        "asset_hostname": "www.filigran.io",
        "asset_ips": ["93.184.216.34"],
        "asset_seen_ip": "93.184.216.34",
    }
    normalize_input_data = _given_normalize_input_data(
        shodan_injector, content, assets=[asset], selector_key="assets"
    )

    # When: the contract is executed
    results, urls = _when_execute(
        shodan_injector.shodan_client_api, normalize_input_data
    )

    # Then: the asset hostname is queried, never its IP
    assert results["targets"] == ["www.filigran.io"]  # noqa: S101
    assert "hostname:www.filigran.io,*.www.filigran.io" in urls[0]  # noqa: S101


def test_hostname_wins_in_assets_mode(shodan_injector):
    """Scenario: the scenario switched the run to an asset, the hostname is set."""
    # Given: an inject whose hostname is set, run on an asset by the scenario
    content = {
        "target_selector": "assets",
        "hostname": "filigran.io",
        "auto_create_assets": False,
    }
    asset = {
        "asset_id": "asset-id",
        "asset_hostname": "www.example.com",
        "asset_ips": [],
        "asset_seen_ip": None,
    }
    normalize_input_data = _given_normalize_input_data(
        shodan_injector, content, assets=[asset], selector_key="assets"
    )

    # When: the contract is executed
    results, urls = _when_execute(
        shodan_injector.shodan_client_api, normalize_input_data
    )

    # Then: the hostname is queried, not the asset host name
    assert results["targets"] == ["filigran.io"]  # noqa: S101
    assert len(urls) == 1  # noqa: S101


def test_assets_mode_skips_assets_that_name_no_domain(shodan_injector):
    """Scenario: assets without a host name, or whose host name is not a domain."""
    # Given: the targeted assets of a domain discovery
    content = {"target_selector": "assets", "auto_create_assets": False}
    assets = [
        {"asset_id": "a1", "asset_hostname": "www.filigran.io", "asset_ips": []},
        {"asset_id": "a2", "asset_hostname": None, "asset_ips": []},
        {"asset_id": "a3", "asset_hostname": "WIN-SRV01", "asset_ips": []},
        {"asset_id": "a4", "asset_hostname": "10.0.0.1", "asset_ips": []},
    ]
    for asset in assets:
        asset["asset_seen_ip"] = None
    normalize_input_data = _given_normalize_input_data(
        shodan_injector, content, assets=assets, selector_key="assets"
    )

    # When: the contract is executed
    results, urls = _when_execute(
        shodan_injector.shodan_client_api, normalize_input_data
    )

    # Then: only the domain is queried, the others are named as skipped
    assert results["targets"] == ["www.filigran.io"]  # noqa: S101
    assert len(urls) == 1  # noqa: S101
    assert results["skipped_targets"] == [  # noqa: S101
        "asset a2 (no host name)",
        "win-srv01 (not a domain name)",
        "10.0.0.1 (IP address)",
    ]


@pytest.mark.parametrize(
    "targets", ["", None], ids=["empty_targets", "missing_targets"]
)
def test_both_fields_empty_fail_clearly(shodan_injector, targets):
    """Scenario: both the hostname and the targets are empty."""
    # Given: an inject with no domain at all
    normalize_input_data = _given_normalize_input_data(
        shodan_injector, _manual_content(hostname="", targets=targets)
    )

    # When / Then: the execution fails and names both fields
    with pytest.raises(MissingRequiredFieldError) as error:
        _when_execute(shodan_injector.shodan_client_api, normalize_input_data)
    assert "'hostname'" in str(error.value)  # noqa: S101
    assert "'targets'" in str(error.value)  # noqa: S101


def test_contract_is_targetable():
    """Scenario: the contract is targetable by a chained scenario."""
    # Given / When: the Domain Discovery contract
    fields = _contract_fields(ShodanContractId.DOMAIN_DISCOVERY)

    # Then: a target selector and a manual targets field, shown in manual mode
    assert "target_selector" in fields  # noqa: S101
    targets = fields["targets"]
    assert targets["type"] == "text"  # noqa: S101
    assert targets["mandatory"] is False  # noqa: S101
    assert targets["mandatoryConditionFields"] == []  # noqa: S101
    assert targets["visibleConditionValues"] == {  # noqa: S101
        "target_selector": ["manual"]
    }
    # And: the hostname stays, optional, and says it holds a domain
    hostname = fields["hostname"]
    assert hostname["mandatory"] is False  # noqa: S101
    assert hostname["argumentType"] == "domain"  # noqa: S101
    assert hostname["mandatoryConditionFields"] == []  # noqa: S101
    assert hostname["visibleConditionValues"] == {  # noqa: S101
        "target_selector": ["manual"]
    }


@pytest.mark.parametrize(
    "contract_id",
    [
        ShodanContractId.CVE_ENUMERATION,
        ShodanContractId.CVE_SPECIFIC_WATCHLIST,
        ShodanContractId.CRITICAL_PORTS_AND_EXPOSED_ADMIN_INTERFACE,
        ShodanContractId.CLOUD_PROVIDER_ASSET_DISCOVERY,
    ],
)
def test_other_contracts_keep_a_mandatory_hostname(contract_id):
    """The other hostname contracts are unchanged: no targets field, the
    hostname mandatory in manual mode.
    """
    fields = _contract_fields(contract_id)
    assert "targets" not in fields  # noqa: S101
    assert fields["hostname"]["mandatoryConditionFields"] == [  # noqa: S101
        "target_selector"
    ]


def _contract_fields(contract_id: str) -> dict:
    contract = next(
        c for c in ShodanContracts().contracts() if c["contract_id"] == contract_id
    )
    content = contract["contract_content"]
    content = json.loads(content) if isinstance(content, str) else content
    return {f["key"]: f for f in content["fields"]}


# --------
# Given Methods
# --------


def _manual_content(hostname: str | None, targets: str | None) -> dict:
    """Build a manual-target inject content as the platform sends it: an empty or
    missing hostname, the scenario target in ``targets``.
    """
    content: dict = {"target_selector": "manual", "auto_create_assets": False}
    if hostname is not None:
        content["hostname"] = hostname
    if targets is not None:
        content["targets"] = targets
    return content


def _message(content: dict, assets: list[dict] | None = None) -> dict:
    return {
        "injection": {
            "inject_id": "inject-id",
            "inject_injector_contract": {
                "convertedContent": {
                    "contract_id": ShodanContractId.DOMAIN_DISCOVERY.value
                }
            },
            "inject_content": content,
        },
        "assets": assets or [],
    }


def _given_normalize_input_data(
    injector,
    content: dict,
    assets: list[dict] | None = None,
    selector_key: str = "manual",
) -> NormalizeInputData:
    return injector._normalize_input_data(
        _message(content, assets), content, selector_key, "automatic"
    )


# --------
# When Methods
# --------


def _fake_request_data(urls: list[str]):
    def fake(method, url):
        if "api-info" in url:
            return USER_INFO
        urls.append(url)
        return SEARCH_RESPONSE

    return fake


def _when_execute(
    client: ShodanClientAPI, normalize_input_data: NormalizeInputData
) -> tuple[dict, list[str]]:
    """Run process_shodan_search with the HTTP calls mocked; return the results
    and the search URLs called.
    """
    urls: list[str] = []
    with patch.object(client, "_request_data", side_effect=_fake_request_data(urls)):
        results, _ = client.process_shodan_search(
            normalize_input_data=normalize_input_data
        )
    return results, urls
