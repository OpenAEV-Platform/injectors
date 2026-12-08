Feature: CHK.010 Kubernetes base provider
  The registered Kubernetes route validates local input, requests the complete Kubernetes
  provider scope once, and emits deterministic mapped Kubernetes findings.

  Scenario: The default registry exposes the stable Kubernetes contract
    Given the canonical routes "aws", "azure", "gcp", and "kubernetes"
    When the default contracts are serialized
    Then exactly four contracts are registered in canonical order
    And the Kubernetes UUIDv5 and external ID are stable
    And its only field is the credential picker and it inherits the shared outputs

  Scenario: Invalid Kubernetes input is rejected locally
    Given a form carrying a kubeconfig or context value, or no credential reference
    When the Kubernetes contract parses the form
    Then it rejects the request without authenticating or dispatching Prowler

  Scenario: Valid Kubernetes input is dispatched to the client once
    Given a Kubernetes injection with a credential reference
    When the Kubernetes contract executes
    Then the client is invoked exactly once
    And no service, check, or compliance narrowing is present

  Scenario: A credential without a kubeconfig never starts Prowler
    Given a resolved credential whose type carries no kubeconfig
    When the real client composition runs
    Then the credential is reported incompatible before any subprocess starts
    And no temporary file remains

  Scenario: Only normalized Kubernetes findings are emitted
    Given ordered OCSF records for Kubernetes and other cloud providers
    When a successful command result is mapped
    Then only case-normalized Kubernetes findings are retained in source order
    And every retained finding preserves all 14 mapped fields
    And text output contains every finding while vulnerability output contains only failures

  Scenario: OpenAEV runtime success is completed end to end
    Given a fake Prowler client and a valid Kubernetes injection
    When the injector receives the message
    Then reception occurs before one SUCCESS callback
    And structured output and the dynamic Rich trace contain the same mapped findings
    And credentials and process internals are absent

  Scenario: OpenAEV runtime failure is safe
    Given a Kubernetes injection without a credential reference and containing secret canaries
    When the injector receives the message
    Then no Prowler request is made
    And one ERROR callback contains no secret canary
