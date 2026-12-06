# -- CONTRACT --
TYPE = "openaev_tls_pqc"
TLS_PQC_CHECK_CONTRACT = "8f3c2a71-5d4e-4b9a-a6c1-3e7f90d2b154"

# -- INJECT FIELDS --
PORTS_KEY = "ports"
DEFAULT_PORTS = "443"
PROBE_TIMEOUT_KEY = "probe_timeout_seconds"
# Scope guard: empty = every target is probed (the behaviour before the guard).
SCOPE_DOMAINS_KEY = "scope_domains"
CONFIRMED_HOSTS_KEY = "confirmed_out_of_scope_hosts"

# -- OUTPUT FIELDS --
# Migration notes, one line each (Text, no severity): sound today but classical,
# or not assessed (handshake failed, not checked). They never fail the check.
FINDINGS_FIELD = "findings"
# Certificates weak today (expired, SHA-1 signature, key too small) as Weakness
# items {asset_id, host, name, severity, details}: medium, the check stays green.
WEAKNESSES_FIELD = "weaknesses"
PQC_READY_FIELD = "pqc_ready_endpoints"
# Exposures as CVE-shaped items {id, host, severity, asset_id}: OpenAEV matches
# the VULNERABILITY expectation per asset on this output (an asset with an item
# is vulnerable, an asset without one is not).
EXPOSURES_FIELD = "exposures"
EXPOSURE_IDS = {
    "no hybrid key exchange": "TLS-PQC-CLASSICAL-KEY-EXCHANGE",
    "legacy protocol": "TLS-PQC-LEGACY-PROTOCOL",
}
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
ACTION_OUTPUT_FIELD = "action_output"
OUTPUT_LABELS = ["tls", "pqc"]

# -- CRYPTOGRAPHY --
# Hybrid post-quantum key exchange (ML-KEM-768 with X25519), the group browsers
# and TLS libraries offer first since 2025.
HYBRID_GROUP = "X25519MLKEM768"
# What the main handshake offers, hybrid first, then the classical groups a
# server may fall back to.
CLIENT_GROUPS = "X25519MLKEM768:X25519:secp256r1:secp384r1"
