from unittest.mock import patch

import requests

from shodan.models import ShodanRestAPI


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
