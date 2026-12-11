Feature: Shodan - Domain Discovery takes its domains from the scenario targets
	As a security analyst running a chained scenario,
	I want to set the seed domain only in the scenario scope,
	So that the Domain Discovery queries it without typing it again in the hostname field.

	Scenario: The hostname field wins when it is set
		Given a manual domain discovery inject with hostname "filigran.io" and targets "example.com"
		When I execute process_shodan_search with the DOMAIN_DISCOVERY contract
		Then only "filigran.io" is queried

	Scenario: An empty hostname takes the domains of the targets
		Given a manual domain discovery inject with an empty hostname and targets "filigran.io"
		When I execute process_shodan_search with the DOMAIN_DISCOVERY contract
		Then only "filigran.io" is queried

	Scenario: IP addresses in the targets are skipped
		Given a manual domain discovery inject with an empty hostname and targets "filigran.io, 1.2.3.4, 2001:db8::1"
		When I execute process_shodan_search with the DOMAIN_DISCOVERY contract
		Then only "filigran.io" is queried
			And the skipped targets are "1.2.3.4" and "2001:db8::1"

	Scenario: Targets made only of IP addresses query nothing
		Given a manual domain discovery inject with an empty hostname and targets "1.2.3.4"
		When I execute the Shodan injector
		Then Shodan is never searched
			And the execution succeeds and says the IP address was skipped

	Scenario: Assets mode queries the hostname of the targeted asset
		Given a domain discovery inject on assets whose asset has the hostname "www.filigran.io"
		When I execute process_shodan_search with the DOMAIN_DISCOVERY contract
		Then only "www.filigran.io" is queried

	Scenario: Both the hostname and the targets are empty
		Given a manual domain discovery inject with an empty hostname and no targets
		When I execute process_shodan_search with the DOMAIN_DISCOVERY contract
		Then a MissingRequiredFieldError names the hostname and targets fields

	Scenario: The contract is targetable by a chained scenario
		Given the Shodan contracts
		When I read the Domain Discovery contract
		Then it has a target selector and a manual "targets" field
			And its hostname field is not mandatory
