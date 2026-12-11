"""Safety check for a kubeconfig that comes from outside the injector.

A kubeconfig is user-controlled even when a stored credential carries it. Its
exec and auth-provider plugins, and every file-path setting, could run commands
or read files on the injector host when Prowler loads it. A credential type
that carries a kubeconfig must pass its content through ``reject_unsafe_kubeconfig``
before the content is materialized.
"""

import yaml

# Kubeconfig settings allowed for credential-supplied kubeconfigs. Anything
# else, including exec and auth-provider plugins and every file-path setting,
# is rejected.
_KUBECONFIG_TOP_LEVEL_KEYS = frozenset(
    {
        "apiVersion",
        "kind",
        "clusters",
        "contexts",
        "users",
        "current-context",
        "preferences",
    }
)
_KUBECONFIG_ENTRY_KEYS = {
    "clusters": (
        "cluster",
        frozenset(
            {
                "server",
                "certificate-authority-data",
                "insecure-skip-tls-verify",
                "tls-server-name",
            }
        ),
    ),
    "contexts": ("context", frozenset({"cluster", "user", "namespace"})),
    "users": (
        "user",
        frozenset({"token", "client-certificate-data", "client-key-data"}),
    ),
}
_UNSAFE_KUBECONFIG = "kubeconfig contains unsupported settings"


def _is_scalar_setting(key: str, value: object) -> bool:
    if key == "insecure-skip-tls-verify":
        return isinstance(value, bool)
    return isinstance(value, str)


def _check_kubeconfig_entries(
    section: object, entry_key: str, allowed: frozenset[str]
) -> None:
    if section is None:
        return
    if not isinstance(section, list):
        raise ValueError(_UNSAFE_KUBECONFIG)
    for entry in section:
        if not isinstance(entry, dict) or not set(entry) <= {"name", entry_key}:
            raise ValueError(_UNSAFE_KUBECONFIG)
        if not isinstance(entry.get("name", ""), str):
            raise ValueError(_UNSAFE_KUBECONFIG)
        settings = entry.get(entry_key, {})
        if not isinstance(settings, dict) or not set(settings) <= allowed:
            raise ValueError(_UNSAFE_KUBECONFIG)
        if not all(_is_scalar_setting(key, value) for key, value in settings.items()):
            raise ValueError(_UNSAFE_KUBECONFIG)


def reject_unsafe_kubeconfig(text: str) -> None:
    """Raise ``ValueError`` unless the kubeconfig only has inline, safe settings."""
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                raise ValueError(_UNSAFE_KUBECONFIG)
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        raise ValueError("kubeconfig must be valid YAML") from None
    if (
        not isinstance(document, dict)
        or not set(document) <= _KUBECONFIG_TOP_LEVEL_KEYS
    ):
        raise ValueError(_UNSAFE_KUBECONFIG)
    for key in ("apiVersion", "kind", "current-context"):
        if key in document and not isinstance(document[key], str):
            raise ValueError(_UNSAFE_KUBECONFIG)
    if not isinstance(document.get("preferences", {}), dict):
        raise ValueError(_UNSAFE_KUBECONFIG)
    for section, (entry_key, allowed) in _KUBECONFIG_ENTRY_KEYS.items():
        _check_kubeconfig_entries(document.get(section), entry_key, allowed)
