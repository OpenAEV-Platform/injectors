# -- CONTRACT --
TYPE = "openaev_nmap"
TCP_SYN_SCAN_CONTRACT = "0b7f3674-ac5d-4b95-b749-6665e74a211f"
TCP_CONNECT_SCAN_CONTRACT = "93d27459-68d0-43b1-ad65-eacc3cfa5cf7"
FIN_SCAN_CONTRACT = "6f4d7e18-c730-484a-bb09-c9c321820c0a"
TCP_SYN_VERSION_SCAN_CONTRACT = "c3a1f5d2-7e4b-4a8c-9f61-2d5b8e0a7c34"
UDP_SCAN_CONTRACT = "5e2b9c47-1d8a-4f63-b0e5-8a7c3d19f2b6"
UDP_VERSION_SCAN_CONTRACT = "a94d6e13-27bf-4c58-9e1a-6f0b2c85d7e4"
UDP_CONTRACTS = (UDP_SCAN_CONTRACT, UDP_VERSION_SCAN_CONTRACT)

# -- UDP BOUNDS (a UDP scan waits for each silent port: without bounds a host takes
# hours). Applied when the inject leaves the field empty. --
# Ports scanned when the inject names neither ports nor top ports.
UDP_DEFAULT_TOP_PORTS = 100
# Retries per port: a silent UDP port is retried, so each retry multiplies the time.
# The deployment default applies when it is lower.
UDP_DEFAULT_MAX_RETRIES = 1

# -- TUNING FIELDS (optional; empty = nmap's default) --
TIMING_KEY = "timing_template"
TIMING_DEFAULT = "default"
TIMING_TEMPLATES = ("T0", "T1", "T2", "T3", "T4", "T5")
# Templates that pace the probes to stay discreet or light on the network.
SLOW_TIMING_TEMPLATES = ("T0", "T1", "T2")
MAX_RETRIES_KEY = "max_retries"
HOST_TIMEOUT_KEY = "host_timeout_seconds"
MAX_RTT_TIMEOUT_KEY = "max_rtt_timeout_ms"
MIN_RATE_KEY = "min_rate"
TOP_PORTS_KEY = "top_ports"
PORTS_KEY = "ports"
TUNING_KEYS = (
    TIMING_KEY,
    MAX_RETRIES_KEY,
    HOST_TIMEOUT_KEY,
    MAX_RTT_TIMEOUT_KEY,
    MIN_RATE_KEY,
    TOP_PORTS_KEY,
    PORTS_KEY,
)
