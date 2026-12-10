# OpenAEV Censys Injector

The Censys injector lets OpenAEV run external attack-surface OSINT discovery as part of attack scenarios using the
[Censys](https://censys.io/) Platform API. It exposes ready-to-use inject contracts (host search, certificate search and
domain discovery), runs the query you provide against the Censys Platform API v3, and reports the discovered hosts,
open ports, certificates and the TLS posture of each service back to OpenAEV as structured findings, scored with a
VULNERABILITY expectation (see [TLS posture and verdict](#tls-posture-and-verdict)). It complements the Shodan injector for external
reconnaissance.

## Table of Contents

- [OpenAEV Censys Injector](#openaev-censys-injector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [How it works](#how-it-works)
  - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenAEV environment variables](#openaev-environment-variables)
    - [Base injector environment variables](#base-injector-environment-variables)
    - [Censys injector environment variables](#censys-injector-environment-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Inject contracts](#inject-contracts)
  - [TLS posture and verdict](#tls-posture-and-verdict)
  - [Domain discovery](#domain-discovery)
  - [Target selection](#target-selection)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

OpenAEV (Breach and Attack Simulation) drives injectors to execute the technical actions of a scenario. The Censys
injector registers a set of discovery contracts with the OpenAEV platform; when an inject using one of these contracts
is played, OpenAEV dispatches a job to the injector, which runs the provided query against the Censys Platform API and
returns the results.

## How it works

Injectors receive their jobs through the message broker (RabbitMQ) configured by the OpenAEV platform. The injector
fetches the broker connection details from OpenAEV at startup, so it only needs to be able to reach the OpenAEV URL and
the RabbitMQ host/port advertised by the platform. At execution time, it also needs outbound access to the Censys
Platform API.

## Requirements

- A running OpenAEV platform, reachable from the injector (along with its RabbitMQ broker).
- A Censys Platform API personal access token (`CENSYS_API_TOKEN`, created in the Censys Platform under Account,
  Personal access tokens) and outbound network access to `https://api.platform.censys.io`. The legacy Search API
  credentials (`CENSYS_API_ID`, `CENSYS_API_SECRET`) still work for one release as a deprecated fallback, used only
  when no token is set.
- No additional system binaries are required: the Censys API is called with the Python `requests` library.
- The Docker image must be built with `--build-context injector_common=../injector_common`, because the injector depends
  on the shared `injector_common` package located one level above this directory.
- For a manual (non-Docker) deployment:
  - Python >= 3.14 and [Poetry](https://python-poetry.org/) >= 2.1.

## Configuration variables

The injector is configured either through environment variables (recommended, read from `docker-compose.yml` / the
`.env` file for a Docker deployment) or through a `config.yml` file (for a manual deployment). Copy the provided
`.env.sample` / `config.yml.sample` and fill in the values flagged with `ChangeMe`.

### OpenAEV environment variables

| Parameter         | config.yml          | Docker environment variable | Mandatory | Description                                                                        |
|-------------------|---------------------|-----------------------------|-----------|------------------------------------------------------------------------------------|
| OpenAEV URL       | `openaev.url`       | `OPENAEV_URL`               | Yes       | The URL of the OpenAEV platform. Must be reachable from where the injector runs.   |
| OpenAEV Token     | `openaev.token`     | `OPENAEV_TOKEN`             | Yes       | The administrator token of the OpenAEV platform.                                   |
| OpenAEV Tenant ID | `openaev.tenant_id` | `OPENAEV_TENANT_ID`         | No        | Tenant identifier for multi-tenant deployments. When set, it must be a valid UUID. |

### Base injector environment variables

| Parameter     | config.yml           | Docker environment variable | Default | Mandatory | Description                                                     |
|---------------|----------------------|-----------------------------|---------|-----------|-----------------------------------------------------------------|
| Injector ID   | `injector.id`        | `INJECTOR_ID`               | /       | Yes       | A unique `UUIDv4` identifier for this injector instance.        |
| Injector Name | `injector.name`      | `INJECTOR_NAME`             | Censys  | No        | The name of the injector as shown in OpenAEV.                   |
| Log Level     | `injector.log_level` | `INJECTOR_LOG_LEVEL`        | error   | No        | Verbosity of the logs. One of `debug`, `info`, `warn`, `error`. |

### Censys injector environment variables

| Parameter       | config.yml          | Docker environment variable | Default                      | Mandatory | Description                                                                     |
|-----------------|---------------------|-----------------------------|------------------------------|-----------|---------------------------------------------------------------------------------|
| API token       | `censys.api_token`  | `CENSYS_API_TOKEN`          | /                            | Yes       | Censys Platform API personal access token (operator credential).                |
| Organization ID | `censys.organization_id` | `CENSYS_ORGANIZATION_ID` | /                          | No        | Censys organization id: the searches use the organization's credits.            |
| Base URL        | `censys.base_url`   | `CENSYS_BASE_URL`           | `https://api.platform.censys.io` | No    | Base URL of the Censys API (`https://search.censys.io` with the deprecated pair). |
| API ID          | `censys.api_id`     | `CENSYS_API_ID`             | /                            | No        | Deprecated: legacy Search API ID, used only without a token (one release).      |
| API Secret      | `censys.api_secret` | `CENSYS_API_SECRET`         | /                            | No        | Deprecated: legacy Search API secret, used only without a token (one release).  |
| Results per page| `censys.per_page`   | `CENSYS_PER_PAGE`           | 50                           | No        | Number of results requested per page (Censys max: 100).                         |
| Max pages       | `censys.max_pages`  | `CENSYS_MAX_PAGES`          | 10                           | No        | Maximum number of result pages to follow via the Censys cursor (bounds usage).  |

> The Censys credentials are injector-level operator credentials configured in `config.yml` / `.env`; they
> are never logged.

## Deployment

### Docker Deployment

This injector depends on the shared `injector_common` package, so the image must be built with a build context that
exposes it:

```shell
docker build --build-context injector_common=../injector_common . -t openaev/injector-censys:latest
```

Create a `.env` file from `.env.sample` and fill in your values (including `CENSYS_API_TOKEN`),
then start the injector with the provided `docker-compose.yml`:

```shell
docker compose up -d
```

> If OpenAEV runs on your host machine while the injector runs in a container, set `OPENAEV_URL` to
> `http://host.docker.internal:<port>` rather than `localhost`. On Linux, also add
> `extra_hosts: ["host.docker.internal:host-gateway"]` to the service, and make sure OpenAEV listens on `0.0.0.0`.

### Manual Deployment

Create a `config.yml` from `config.yml.sample` (set at least `censys.api_token`), then install and
run the injector:

```shell
poetry install
poetry run python -m censys_injector.openaev_censys
```

> For local development against a checkout of [client-python](https://github.com/OpenAEV-Platform/client-python)
> (cloned next to this repository), use `poetry install --with dev,test`.

## Usage

Once started, the injector registers its contracts with OpenAEV and waits for jobs. Add a Censys inject to a scenario or
atomic testing, choose the contract (host search or certificate search), enter a Censys search query, and play it: the
results are attached to the inject once the search completes.

Each contract exposes a single mandatory `Censys search query` field plus expectations. The query uses the standard
[Censys Query Language (CenQL)](https://docs.censys.com/docs/censys-query-language), for example
`host.services.port: 443` for hosts or `cert.parsed.subject.organization: "Example"` for certificates. A query in the
legacy Search API syntax must be rewritten in CenQL when moving to a token.

## Inject contracts

All contracts share the label "Censys" and the `NETWORK` security domain. Each contract issues a Censys Platform API
search (`POST /v3/global/search/query`, bearer token, `organization_id` when set) and returns finding-compatible
outputs.

| Contract                   | Censys records read     | Outputs                                                      |
|----------------------------|-------------------------|-------------------------------------------------------------|
| Censys - Host search       | `host_v1`               | `hosts` (matching IPv4 addresses), `ports_scan` (one finding per host and open port), `tls_posture`, `exposures`, `tls_findings` |
| Censys - Certificate search| `certificate_v1`        | `certificates` (matching SHA-256 fingerprints)              |
| Censys - Domain discovery  | `host_v1`               | `found_assets` (assets), `hosts`, `ports_scan`, `certificates`, `out_of_scope`, `tls_posture`, `exposures`, `tls_findings` |

Results are paginated: the injector follows `next_page_token` up to `max_pages` pages (with `per_page` results per
page, at most 100) to bound credit usage on broad queries.

## TLS posture and verdict

For every TLS service of the hosts found (the in-scope hosts for a domain discovery), the injector reads what Censys
states: protocol versions (`tls.versions`), the key exchange group the server picked (`tls.key_exchange_group`), the
post-quantum groups it accepts (`tls.pqc_groups`) and the leaf key (`cert.parsed.subject_key_info`). The verdict uses
the rules of the `tls-pqc` injector, with a VULNERABILITY expectation ("Not vulnerable"), never a manual one:

| Output         | Type          | Content                                                                                          |
|----------------|---------------|--------------------------------------------------------------------------------------------------|
| `tls_posture`  | text          | One line per service: `ip:port, TLS 1.2/TLS 1.3, kex X25519MLKEM768 (post-quantum hybrid), leaf RSA 2048`. |
| `exposures`    | cve           | One **high** item `{id, host, severity, asset_id}` per service and exposure: `TLS-PQC-CLASSICAL-KEY-EXCHANGE` (classical-only key exchange) or `TLS-PQC-LEGACY-PROTOCOL` (a protocol older than TLS 1.2). It fails the VULNERABILITY expectation. |
| `tls_findings` | text          | One migration note (no severity) per leaf key below the RSA 3072 transition floor; never a fail. |

A service whose key exchange class Censys does not state (no `pqc_groups` field and TLS 1.3 offered) gets no verdict:
passive data never claims what it did not see. The `tls-pqc` injector then checks each asset actively.

## Domain discovery

The **Censys - Domain discovery** contract is the Censys counterpart of Shodan Domain Discovery: it starts from a seed
domain and returns the hosts Censys knows for it, as OpenAEV assets.

| Field                                   | Description                                                                                     |
|-----------------------------------------|-------------------------------------------------------------------------------------------------|
| Seed domain(s)                          | Comma-separated, e.g. `example.com`. When set, it is searched whatever the target type; when empty, the targets give the seed domains. |
| Type of targets                         | `manual` (default), `assets` or `asset-groups`. Read only when the seed domain field is empty.  |
| Domains (`targets`)                     | Manual mode: comma-separated domains. IP addresses and names that are not domains are skipped and named in the report, never searched. |
| Targeted assets / asset groups          | Assets mode: the host names of the assets are the seed domains (assets without a host name, or with a host name that is not a domain, are skipped). |
| Organization                            | Optional: also match the certificates whose subject organization is this value.                 |
| Auto-Create assets                      | Off by default. On: the in-scope hosts are sent as `found_assets` and OpenAEV creates them.     |
| Also create out-of-scope assets         | Off by default, read only with Auto-Create assets on: out-of-scope hosts are created too, tagged `pqc-scope:to-confirm`. |

An inject saved before the target selector existed (only the seed domain set, no type of targets) runs exactly as
before. With no seed domain and no target, the inject fails with a message saying a seed domain is required.

**Chained scenarios.** The seed domain can come from the scenario scope instead of being typed again in the action:
add the domain once as a manual allowlist rule of the scope (e.g. `filigran.io`), leave the seed domain and **Domains**
fields of the action empty, and keep the type of targets on `manual`. The scenario fills the `targets` field of each
run with one target of its scope (or, when that target matched an existing endpoint, switches the run to that asset),
and the injector searches it. A run whose only target is an IP address searches nothing and says so in its message.
The seed domain field is typed `domain`: in the chaining editor it is linked by default to the domains other actions
discover, and keeps its own value, when set, as one more candidate.

The query matches the seed in the host DNS names, the reverse DNS names and the names of the certificates the host
presents (`host.dns.names`, `host.dns.reverse_dns.names`, `host.services.cert.names`), plus the certificate subject
organization when one is given.

**Scope guard.** The scope is the seed domains actually searched (the seed domain field, or the domains taken from the
targets). A host is in scope when one of its names is the seed domain or a subdomain of it (`example.com`,
`www.example.com`); a look-alike such as `example.com.evil.io` or `notexample.com` is not. Only in-scope hosts become
assets by default, one asset per in-scope name with every IP Censys gave for it, tagged `source:censys.io` and
`pqc-scope:in-scope`. Out-of-scope hosts (a shared CDN, a certificate that also names another domain) are listed in
the `out_of_scope` output as `ip (names)` and are never created unless the second box is ticked, in which case they
carry `pqc-scope:to-confirm` so a dynamic asset group can include or exclude them on that tag.

Outputs:

| Output         | Type   | Content                                                                                                  |
|----------------|--------|----------------------------------------------------------------------------------------------------------|
| `found_assets` | asset  | The endpoints to create (sent only with Auto-Create assets on): name, hostname, IPs, tags.               |
| `hosts`        | IPv4   | The IPv4 addresses of the in-scope hosts.                                                                |
| `ports_scan`   | portscan | One finding per in-scope host and open port, `{host, port, service, asset_id}` as Nmap reports them: `host:port (service)`, attached to the asset(s) whose hostname is one of the host's names (none on the first discovery, before the assets exist). |
| `certificates` | text   | One line per TLS service: `ip:port sha256 <fingerprint>, signature <algorithm>, key <type> <size>, issuer <dn>, <TLS version>` (each part present when Censys returned it). |
| `out_of_scope` | text   | The hosts held out of scope, to confirm.                                                                 |
| `tls_posture`, `exposures`, `tls_findings` | text, cve, vulnerability | The TLS posture of the in-scope hosts and its verdict (see [TLS posture and verdict](#tls-posture-and-verdict)). |

The certificate line keeps what a post-quantum review needs from the passive data (signature algorithm, key type
and size, issuer, negotiated TLS version); the `tls-pqc` injector then checks each asset actively.

## Target selection

The host and certificate search contracts do not target OpenAEV assets. The "target" of every inject is the Censys search query provided in the
`query` field, so there is no asset / asset-group / manual selector and no target-property mapping. Scope the search
with the Censys query syntax instead.

The domain discovery contract has a target selector (`manual`, `assets`, `asset-groups`) and the standard manual
`targets` field, so a chained scenario can give it its seed domain (see [Domain discovery](#domain-discovery)). The
seed domain field, when set, always wins.

## Behavior

```mermaid
flowchart LR
    O[OpenAEV inject] -->|job via RabbitMQ| I(Censys injector)
    I -->|POST /v3/global/search/query| S[Censys Platform API]
    S -->|paginated hits| I
    I -->|hosts + ports_scan + TLS posture / certificates| O
```

On each job the injector acknowledges reception, reads the search query from the inject, calls the Censys Platform API
search (following `next_page_token` across pages), extracts the hosts, ports and TLS posture (host search, domain
discovery) or the certificate fingerprints (certificate search), and returns a structured result together with a
success or error status.

## Debugging

Set `INJECTOR_LOG_LEVEL=debug` for more verbose logs. Common issues:

- Authentication failures (`HTTP 401`/`403`): verify `CENSYS_API_TOKEN` (a Platform personal access token), and
  `CENSYS_ORGANIZATION_ID` when set (the token's user must belong to that organization).
- A warning "legacy Search API" at start: the injector runs on the deprecated `CENSYS_API_ID` / `CENSYS_API_SECRET`;
  set `CENSYS_API_TOKEN`.
- `HTTP 429 Too Many Requests`: you are exceeding your Censys rate limit; lower `CENSYS_PER_PAGE` / `CENSYS_MAX_PAGES` or
  reduce how often the inject runs.
- No results: confirm the query is valid CenQL for the selected data set (`host.` fields vs. `cert.` fields).

## Additional information

- Censys website: [https://censys.io/](https://censys.io/)
- Censys Platform API documentation: [https://docs.censys.com/reference](https://docs.censys.com/reference)
- Censys Query Language: [https://docs.censys.com/docs/censys-query-language](https://docs.censys.com/docs/censys-query-language)
- Create a personal access token: [https://docs.censys.com/docs/platform-api](https://docs.censys.com/docs/platform-api)
