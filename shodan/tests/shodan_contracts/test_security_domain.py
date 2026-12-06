"""Security domain on every shodan contract: Shodan queries an internet scan
database about hosts, ports and services, so each built contract declares the
Network security domain (as the Censys and TLS/PQC contracts do); without it
the platform files the contract under "To classify"."""

from pyoaev.security_domain.types import SecurityDomains

from shodan.contracts.shodan_contracts import ShodanContractId, ShodanContracts


def test_every_contract_declares_the_network_security_domain():
    contracts = ShodanContracts().contracts()
    assert len(contracts) == len(ShodanContractId)
    for contract in contracts:
        assert contract["contract_domains"] == [
            SecurityDomains.NETWORK.value
        ], contract["contract_id"]
