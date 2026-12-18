from unittest.mock import patch

import pytest
import requests

from shodan.injector.openaev_shodan import ShodanContractId
from shodan.models import ShodanRequestError, ShodanRestAPI


def test_connection_error_reports_the_failure_without_the_api_key(shodan_client_api):
    # A connection error has no response, and its message quotes the URL with the API key.
    error = requests.ConnectionError(
        "Max retries exceeded with url: /shodan/host/search?key=test-api-key"
    )

    with patch("shodan.services.client_api.requests.request", side_effect=error):
        result = shodan_client_api._process_request(
            raw_input=["filigran.io"], request_api=ShodanRestAPI.SEARCH_SHODAN
        )

    [failure] = result["data"]
    assert failure["is_error"] is True
    assert failure["response"]["reason"] == "ConnectionError"
    assert "key=***" in failure["response"]["error"]
    assert "test-api-key" not in str(result)


CONNECTION_ERROR_QUOTING_THE_KEY = requests.ConnectionError(
    "Max retries exceeded with url: /api-info?key=test-api-key"
)


def test_quota_failure_is_reported_without_the_api_key(shodan_client_api):
    with patch(
        "shodan.services.client_api.requests.request",
        side_effect=CONNECTION_ERROR_QUOTING_THE_KEY,
    ):
        with pytest.raises(ShodanRequestError) as raised:
            shodan_client_api._get_user_info()

    assert "ConnectionError" in str(raised.value)
    assert "key=***" in str(raised.value)
    assert "test-api-key" not in str(raised.value)
    # The original exception quotes the key: it must not be chained into the traceback.
    assert raised.value.__cause__ is None
    assert raised.value.__suppress_context__ is True


def test_everything_down_reports_the_connection_failure_without_the_api_key(
    shodan_injector,
):
    data = {
        "injection": {
            "inject_id": "inject-id",
            "inject_injector_contract": {
                "convertedContent": {
                    "contract_id": ShodanContractId.DOMAIN_DISCOVERY.value
                }
            },
            "inject_content": {
                "target_selector": "manual",
                "hostname": "example.com",
                "auto_create_assets": False,
            },
        },
    }

    with patch(
        "shodan.services.client_api.requests.request",
        side_effect=CONNECTION_ERROR_QUOTING_THE_KEY,
    ):
        shodan_injector.process_message(data)

    callback = shodan_injector.helper.api.inject.execution_callback.call_args.kwargs[
        "data"
    ]
    assert callback["execution_status"] == "ERROR"
    assert "ConnectionError" in callback["execution_message"]
    assert "key=***" in callback["execution_message"]
    assert "test-api-key" not in str(shodan_injector.helper.mock_calls)
