# OpenAEV TLS and Post-Quantum Readiness Injector

The TLS and post-quantum readiness injector lets OpenAEV check what your TLS endpoints actually negotiate, as a step
of a scenario. For every target host and port it connects as a plain TLS client (handshakes only, no exploit traffic)
and reports:

- the TLS versions the server accepts (1.0, 1.1, 1.2, 1.3);
- whether it negotiates the hybrid post-quantum key exchange `X25519MLKEM768` (ML-KEM-768 with X25519) when the client
  offers it first, and the negotiated version, cipher and group;
- the certificate chain it sends, with each certificate's signature algorithm, public key algorithm and size, CA flag
  and expiry;
- a flag on every CA certificate of the chain that uses an ECDSA P-256 key (Chrome stops trusting P-256 CA keys from
  15 March 2027);
- a flag on every classical key below the transition sizes (RSA under 3072 bits, EC under P-384).

The findings are worded the same way on every run, so replaying the inject after a change proves what moved.

## Table of Contents

- [Why](#why)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
- [Inject contract](#inject-contract)
- [Scope guard](#scope-guard)
- [Verdict](#verdict)
- [Security platform](#security-platform)
- [Outputs](#outputs)
- [What "post-quantum ready" means here](#what-post-quantum-ready-means-here)
- [Limits](#limits)

## Why

Traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists ("harvest now,
decrypt later"). The NSA advisory "Immediate Actions to Push Toward Post-Quantum" (2 December 2026) asks to move to
TLS 1.3 with a hybrid post-quantum key exchange, to modernise trust anchors (RSA-3072 or P-384 roots) and to plan the
certificate migration. An inventory says what is deployed; this injector validates what each endpoint negotiates, and
the same inject is the retest after the fix.

## How it works

The injector receives its jobs from the OpenAEV platform through RabbitMQ, like every injector. For each endpoint it
runs `openssl s_client` (OpenSSL 3.5 or later, bundled in the image):

1. one handshake offering TLS 1.2 and 1.3 with the groups `X25519MLKEM768:X25519:secp256r1:secp384r1` (hybrid first)
   and `-showcerts`: the negotiated version, cipher and group, and the chain;
2. one handshake pinned to each version (`-tls1`, `-tls1_1`, `-tls1_2`, `-tls1_3`): the versions accepted. TLS 1.0 and
   1.1 are offered at security level 0, otherwise OpenSSL 3 would not offer them at all.

A hostname target is probed with SNI; an IP address without. No application data is sent.

## Requirements

- OpenAEV Platform >= 1.19.0, reachable from the injector (along with its RabbitMQ broker)
- For a manual (non-Docker) deployment:
  - Python >= 3.14 and [Poetry](https://python-poetry.org/) >= 2.1
  - OpenSSL >= 3.5 on the `PATH` (`openssl list -kem-algorithms` lists `MLKEM768`); an older OpenSSL never negotiates
    the hybrid group, so every endpoint would be reported without it

## Configuration variables

Copy `.env.sample` (Docker) or `config.yml.sample` (manual) and fill in the values flagged `ChangeMe`.

| Parameter                 | config.yml                              | Docker environment variable              | Default                          | Mandatory | Description                                                                                           |
|---------------------------|-----------------------------------------|------------------------------------------|----------------------------------|-----------|-------------------------------------------------------------------------------------------------------|
| OpenAEV URL               | `openaev.url`                           | `OPENAEV_URL`                            | /                                | Yes       | The URL of the OpenAEV platform, reachable from the injector.                                         |
| OpenAEV Token             | `openaev.token`                         | `OPENAEV_TOKEN`                          | /                                | Yes       | The administrator token of the OpenAEV platform.                                                      |
| OpenAEV Tenant ID         | `openaev.tenant_id`                     | `OPENAEV_TENANT_ID`                      | /                                | No        | Tenant identifier for multi-tenant deployments (a UUID).                                              |
| Injector ID               | `injector.id`                           | `INJECTOR_ID`                            | /                                | Yes       | A unique UUIDv4 for this injector instance.                                                           |
| Injector name             | `injector.name`                         | `INJECTOR_NAME`                          | TLS and post-quantum readiness   | No        | Name of the injector.                                                                                 |
| Log level                 | `injector.log_level`                    | `INJECTOR_LOG_LEVEL`                     | error                            | No        | `debug`, `info`, `warn` or `error`.                                                                   |
| Handshake timeout         | `tls_pqc.default_probe_timeout_seconds` | `TLS_PQC_DEFAULT_PROBE_TIMEOUT_SECONDS`  | 10                               | No        | Timeout of one handshake when the inject leaves it empty. Each endpoint costs up to five handshakes.   |
| Scan time limit           | `tls_pqc.scan_timeout`                  | `TLS_PQC_SCAN_TIMEOUT`                   | platform threshold - 60 s        | No        | Ceiling of a whole run. Endpoints not reached are reported not checked and the inject ends WARNING.   |

## Deployment

### Docker

```shell
cp .env.sample .env   # fill in the ChangeMe values
docker compose up -d
```

### Manual

```shell
cp config.yml.sample config.yml   # fill in the ChangeMe values
poetry install
poetry run python -m tls_pqc.openaev_tls_pqc
```

## Inject contract

**TLS and post-quantum readiness check** (MITRE ATT&CK T1595, Active Scanning).

| Field                         | Description                                                                                       |
|-------------------------------|---------------------------------------------------------------------------------------------------|
| Type of targets               | Assets, asset groups or manual targets.                                                           |
| Targeted assets property      | Which asset property gives the address (automatic, hostname, seen IP, local IP).                  |
| Manual targets                | Comma-separated `host`, `host:port` or `https://host[:port]` (the scheme and path are dropped); a target with a port keeps its own port. |
| TLS ports to check            | Comma-separated ports, default `443`.                                                             |
| Timeout per handshake         | Seconds; empty takes the deployment default.                                                      |
| Scope domains                 | Optional, comma-separated. When set, only these domains and their subdomains are probed (scope guard below). Empty: every target is probed. |
| Out-of-scope hosts confirmed  | Optional, comma-separated host names or IPs the user confirmed: probed even outside the scope domains. |
| Expectations                  | "Post-quantum ready", a VULNERABILITY expectation selected by default and scored per target by the injector (see Verdict). |

## Scope guard

With scope domains set, an endpoint is probed only when its host is a scope domain or one of their subdomains, when
the asset it stands for has such a hostname (an asset targeted by its IP), or when the host is listed among the
confirmed out-of-scope hosts. Every other endpoint is held back: it is never probed, it is named in the inject message
(`N held back out of scope (not probed): host:port, ...`) and in `action_output` (`out_of_scope`), and the inject ends
`WARNING`. When every target is out of scope, nothing is probed and the inject ends `ERROR`.

This pairs with the Censys domain discovery contract: the assets it creates carry `pqc-scope:in-scope` or
`pqc-scope:to-confirm`, a dynamic asset group on the first tag (plus the assets added by hand) is the target, and the
scope domains repeat the seed, so an asset from another source (Shodan Domain Discovery tags `source:shodan.io` only)
or a mistagged one is still not probed outside the seed domain.

## Verdict

A weak TLS posture is a vulnerability proven by a probe, so the contract scores it with a VULNERABILITY expectation
(success = not vulnerable), one per target asset, never a manual expectation:

- **Vulnerable (fail):** the key exchange is classical only (no hybrid `X25519MLKEM768`: traffic is exposed to
  harvest now, decrypt later today), or a protocol older than TLS 1.2 is accepted. Each is a **high** finding.
- **Not vulnerable (success):** the hybrid post-quantum key exchange is negotiated and only TLS 1.2 or later is
  accepted.
- A certificate weak today (expired, signed with SHA-1 or MD5, RSA or DSA key under 2048 bits, curve under 256 bits)
  is a **medium** Weakness finding linked to the asset: it never fails the expectation.
- A certificate sound today but classical (RSA 2048, ECDSA P-256, a CA on P-256) and TLS 1.3 missing are migration
  notes (Text, no severity): they never fail the expectation. RSA 2048 is a note, not a weakness: it resists
  classical attacks and a certificate signature cannot be forged after the fact.
- An endpoint whose handshake failed, or that the scan time limit left unchecked, has no verdict. An asset none of
  whose endpoints got one gets no result from this security platform: its expectation is not scored not vulnerable.
- A handshake whose connection fails (timeout, refused, reset, closed before any TLS answer) says nothing about the
  server's TLS: it is retried twice, after 1 s and 3 s, never past the scan time limit. If it still fails, the
  endpoint has no verdict, rather than one computed without it. A handshake that got a cipher is kept, even when the
  connection fails on shutdown. A reset or a close on a handshake pinned to one TLS version is the server refusing
  that version: it is not retried, and the version counts as not accepted. A pinned version silently dropped on
  every attempt (a firewall filtering legacy TLS) counts as not accepted too, when the drop is proven aimed at that
  version: a later pinned handshake got a TLS answer, or the main handshake offered the version and the server chose
  an older one. Without that proof (the whole host stops answering, as under a rate limit), the endpoint has no verdict.
  The injector runs at most 8 handshakes at a time, across all its injects, so a large run does not overload a
  shared front end. The wait for a free slot counts in the handshake timeout, and no handshake starts or runs past
  the scan time limit: an endpoint cut short has no verdict.

The exposures are sent in the `exposures` output (type `cve`): OpenAEV attributes each item to its asset by
`asset_id` and fails that asset's expectation; an asset without one is scored not vulnerable. When no endpoint of the
inject was reached, the injector leaves the `exposures` output out, so OpenAEV scores no asset. In an inject where some
endpoints were reached, OpenAEV still scores the assets not reached as not vulnerable: target one asset per inject (as
a chained run does) to keep them unscored.

## Security platform

As the Nuclei injector does, the injector declares itself at startup as a security platform named **TLS and
post-quantum readiness**, of type `VULNERABILITY_SCANNER` (keyed on the injector type, logo included). The
"Post-quantum ready" expectation expects that platform type, and after each check the injector sends the execution
signatures of every target asset with the VULNERABILITY extra signature, so each asset's expectation reads
**Not vulnerable** or **Vulnerable** with this platform as its source. On an OpenAEV without the
`VULNERABILITY_SCANNER` type the registration is refused: the injector logs a warning and keeps working.

Manual targets carry no per-target expectation (OpenAEV creates them from the inject's assets). A manual host that
is exactly the hostname of one existing asset is checked as that asset; the inject trace says so and recommends
targeting assets or an asset group to get a verdict per target.

## Outputs

| Output                 | Type          | Finding | Content                                                                                       |
|------------------------|---------------|---------|-----------------------------------------------------------------------------------------------|
| `findings`             | text          | yes     | One migration note per line, no severity, e.g. `api.example.com:443: certificate 'CN=api' key RSA 2048 bits is below the RSA 3072 transition floor`. Also the endpoints not reached or not checked. |
| `weaknesses`           | weakness      | yes     | One entry per certificate weak today: `asset_id`, `host`, `name` (the finding line, e.g. `api.example.com:443: certificate 'CN=api' is weak: signed with sha1WithRSAEncryption`), `severity` (`medium`) and `details` (negotiated version and group, accepted versions). |
| `exposures`            | cve           | yes     | One entry per exposure and endpoint: `id` (`TLS-PQC-CLASSICAL-KEY-EXCHANGE` or `TLS-PQC-LEGACY-PROTOCOL`), `host` (`host:port`), `severity` (`high`), `asset_id`. Fails the VULNERABILITY expectation of the asset. |
| `pqc_ready_endpoints`  | text          | no      | The endpoints that passed every check.                                                        |
| `action_output`        | action output | no      | The full JSON report: per endpoint, versions, group, cipher, chain and findings, and `by_asset`, the inventory per asset. |

Each weakness and exposure is attached to its target asset: OpenAEV reads `asset_id` and creates one finding per asset
(a manual target has no asset and gives a finding without one). The weakness finding value is its line, so a replay
matches the same finding. No output uses the `vulnerability` type.

A post-quantum ready endpoint is not a problem, so it is never a finding (OpenAEV findings carry no passed state). The
per-asset inventory, ready and not ready alike, is the `by_asset` object of `action_output`, keyed by asset id (`""`
for manual targets): `{"<asset_id>": {"ready": [...], "not_ready": [...], "not_checked": [...], "vulnerable": [...],
"unreachable": [...], "details": [...]}}`.

Each tested asset also gets one execution trace on that asset, `EXECUTED` when every endpoint of the asset was checked
and is post-quantum ready, `WARNING` when it got a verdict otherwise, `ERROR` when it got none (OpenAEV reads a
successful trace as a completed test, and would score the asset not vulnerable). It names the verdict and, per endpoint, the negotiated protocol, the
key exchange group and the certificate chain keys, e.g. `web.example.com (asset web-01): post-quantum ready
(web.example.com:443); verdict: not vulnerable; web.example.com:443 TLSv1.3, group X25519MLKEM768, chain RSA 2048,
RSA 2048`. An asset with no target value gets its `ERROR` trace before the check; a manual target gets
no asset trace.

Kinds: `no hybrid key exchange`, `legacy protocol` (exposures); `weak certificate` (weakness); `no TLS 1.3`,
`CA on P-256`, `key below transition floor`, `handshake failed`, `not checked` (notes).

Finding lines, per endpoint:

- `hybrid post-quantum key exchange X25519MLKEM768 not negotiated (group <group>): traffic is exposed to harvest now, decrypt later`
- `legacy protocol TLSv1.0 accepted` / `legacy protocol TLSv1.1 accepted`
- `TLS 1.3 not supported`
- `CA certificate '<subject>' uses an ECDSA P-256 key, distrusted by Chrome from 15 March 2027`
- `certificate '<subject>' key <algorithm> <bits> bits is below the <floor> transition floor`
- `certificate '<subject>' is weak: <reasons>` (`expired on <date>`, `signed with <algorithm>`, `key <algorithm> <bits> bits is too small`)
- `TLS handshake failed (<reason>)`
- `not checked (scan time limit reached)`

The inject ends `EXECUTED` when every endpoint answered, `WARNING` when some did not (or the time limit was reached,
or assets had no target value), `ERROR` when none answered.

## What "post-quantum ready" means here

An endpoint is reported ready when it negotiates `X25519MLKEM768`, accepts neither TLS 1.0 nor 1.1, and sends no CA
certificate on an ECDSA P-256 key. Certificates themselves stay classical everywhere today (ML-DSA certificates are not
issued by public CAs yet): the key size lines show which ones fall below the interim floor.

## Limits

- The chain is the one the server sends; the root is usually not sent, so a root's key is reported only when the
  server includes it.
- A server that answers TLS 1.3 only to some groups is reported by what it negotiates with the offer above.
- STARTTLS protocols (SMTP, IMAP, LDAP) are not handled: point the inject at the implicit-TLS ports.
