Feature: Prowler multi-provider form input
  An OpenAEV form submission selects exactly one supported Prowler provider and
  references a stored credential: no credential value is a form field, and the
  credential reference stays out of ordinary serialized output.

  Scenario Outline: Select one supported provider input
    Given a "<provider>" provider form input with a credential reference
    When the provider input is accepted
    Then exactly the "<provider>" provider is selected

    Examples:
      | provider   |
      | aws        |
      | azure      |
      | gcp        |
      | kubernetes |

  Scenario Outline: Protect the credential reference
    Given a "<provider>" provider form input with a credential reference
    When the provider input is accepted
    Then its authorisation code is protected from ordinary output

    Examples:
      | provider   |
      | aws        |
      | azure      |
      | gcp        |
      | kubernetes |

  Scenario Outline: Keep accepted provider input immutable
    Given a "<provider>" provider form input with a credential reference
    When the provider input is accepted
    Then neither the provider nor the credential reference can be replaced

    Examples:
      | provider   |
      | aws        |
      | azure      |
      | gcp        |
      | kubernetes |

  Scenario Outline: Safely snapshot accepted provider input
    Given a "<provider>" provider form input with a credential reference
    When the provider input is deeply copied
    Then the snapshot preserves the credential reference without exposing it

    Examples:
      | provider   |
      | aws        |
      | azure      |
      | gcp        |
      | kubernetes |

  Scenario: Reject a missing provider
    Given a form input without a provider
    When the provider input is submitted
    Then the provider input is rejected

  Scenario: Reject an unknown provider
    Given a form input with an unknown provider
    When the provider input is submitted
    Then the provider input is rejected without exposing submitted credentials

  Scenario: Reject fields outside the selected provider
    Given an AWS form input containing an Azure credential field
    When the provider input is submitted
    Then the provider input is rejected without exposing the rejected credential

  Scenario: Reject credential values submitted as form fields
    Given an AWS form input carrying a credential or scope field
    When the provider input is submitted
    Then the provider input is rejected without exposing the submitted value

  Scenario: Reject a provider input without a credential reference
    Given an AWS form input without a credential reference
    When the provider input is parsed at the provider boundary
    Then the credential reference is reported as missing

  Scenario: Accept a kubeconfig with inline credentials only
    Given a kubeconfig that carries an inline token and CA data
    When the kubeconfig is checked
    Then the kubeconfig is accepted

  Scenario Outline: Reject kubeconfig settings that can run commands or read host files
    Given a kubeconfig that contains <setting>
    When the kubeconfig is checked
    Then the kubeconfig is rejected without echoing it

    Examples:
      | setting                              |
      | an exec credential plugin            |
      | an auth-provider command             |
      | a token file path                    |
      | a client certificate file path       |
      | a certificate authority file path    |
      | an unknown top-level setting         |
      | a YAML alias                         |
      | a document that is not a mapping     |
      | invalid YAML                         |

  Scenario Outline: Parse provider input without retaining submitted values
    Given a <rejected> provider form input carrying a credential
    When the provider input is parsed at the provider boundary
    Then only value-free issue locations and categories are reported
    And the rejection keeps no reference to the submitted payload

    Examples:
      | rejected                |
      | unknown provider        |
      | cross-provider field    |
      | plaintext credential field |

  Scenario: Startup configuration remains provider-free
    Given the six standard injector startup settings
    When startup configuration is loaded
    Then no provider input is present in startup configuration

  Scenario: Keep AWS endpoint overrides out of startup configuration
    Given an AWS endpoint override appears in environment or YAML startup input
    When startup configuration is loaded
    Then the AWS endpoint override is not exposed by startup configuration

  Scenario: Use the recommended Prowler executable by default
    Given no Prowler executable path is configured
    When startup configuration is loaded
    Then the Prowler executable path is "/usr/local/bin/prowler"

  Scenario: Configure an absolute Prowler executable path
    Given an absolute Prowler executable path is configured
    When startup configuration is loaded
    Then that Prowler executable path is available as ordinary runtime configuration

  Scenario Outline: Reject an invalid Prowler executable path
    Given the Prowler executable path is "<path>"
    When startup configuration is loaded
    Then the startup configuration is rejected

    Examples:
      | path             |
      |                  |
      |                  |
      | bin/prowler      |

  # ---- Constraints identified ----

  Scenario Outline: Provider selection is a strict discriminator
    Given a form input with provider value "<provider>"
    When the provider input is submitted
    Then the provider input is rejected

    Examples:
      | provider |
      | AWS      |
      |  aws     |
