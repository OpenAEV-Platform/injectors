"""Safety check of a kubeconfig that comes from outside the injector."""

from __future__ import annotations

import pytest

from prowler.models.kubeconfig_safety import reject_unsafe_kubeconfig

SAFE_KUBECONFIG = """\
apiVersion: v1
kind: Config
current-context: audit
preferences: {}
clusters:
- name: prod
  cluster:
    server: https://k8s.example.test:6443
    certificate-authority-data: Q0VSVElGSUNBVEU=
    insecure-skip-tls-verify: false
    tls-server-name: k8s.example.test
contexts:
- name: audit
  context:
    cluster: prod
    user: auditor
    namespace: default
users:
- name: auditor
  user:
    token: TOKEN-CANARY
"""


def test_a_safe_inline_kubeconfig_is_accepted() -> None:
    reject_unsafe_kubeconfig(SAFE_KUBECONFIG)


def test_client_certificate_data_is_accepted() -> None:
    reject_unsafe_kubeconfig(
        "users:\n- name: u\n  user:\n    client-certificate-data: Q0VSVA==\n"
        "    client-key-data: S0VZ\n"
    )


@pytest.mark.parametrize(
    "text",
    (
        # Plugins that run commands on the injector host.
        "users:\n- name: u\n  user:\n    exec:\n      command: /bin/sh\n",
        "users:\n- name: u\n  user:\n    auth-provider:\n      name: gcp\n",
        # File-path settings that read files of the injector host.
        "users:\n- name: u\n  user:\n    tokenFile: /etc/shadow\n",
        "users:\n- name: u\n  user:\n    client-key: /etc/ssl/private/key.pem\n",
        "users:\n- name: u\n  user:\n    client-certificate: /etc/ssl/cert.pem\n",
        "clusters:\n- name: c\n  cluster:\n    certificate-authority: /etc/ca.pem\n",
        "clusters:\n- name: c\n  cluster:\n    proxy-url: http://proxy.example.test\n",
        "users:\n- name: u\n  user:\n    username: u\n    password: p\n",
    ),
    ids=(
        "exec-plugin",
        "auth-provider",
        "token-file",
        "client-key-path",
        "client-certificate-path",
        "certificate-authority-path",
        "proxy-url",
        "basic-auth",
    ),
)
def test_unsupported_settings_are_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="unsupported settings"):
        reject_unsafe_kubeconfig(text)


@pytest.mark.parametrize(
    "text",
    (
        "extensions: []\n",
        "unknown-key: value\n",
        "clusters:\n- name: c\n  cluster: {}\n  extra: value\n",
        "contexts:\n- name: c\n  context:\n    extensions: []\n",
    ),
    ids=("top-level-extensions", "top-level-unknown", "entry-unknown", "context-key"),
)
def test_unknown_keys_are_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="unsupported settings"):
        reject_unsafe_kubeconfig(text)


@pytest.mark.parametrize(
    "text",
    (
        "clusters: not-a-list\n",
        "clusters:\n- not-a-mapping\n",
        "clusters:\n- name: 1\n  cluster: {}\n",
        "clusters:\n- name: c\n  cluster: not-a-mapping\n",
        "clusters:\n- name: c\n  cluster:\n    server: 1\n",
        "clusters:\n- name: c\n  cluster:\n    insecure-skip-tls-verify: 'yes'\n",
        "apiVersion: 1\n",
        "kind: [Config]\n",
        "current-context: 1\n",
        "preferences: not-a-mapping\n",
        "- a\n- list\n",
        "just a string\n",
    ),
)
def test_malformed_structures_are_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="unsupported settings"):
        reject_unsafe_kubeconfig(text)


@pytest.mark.parametrize(
    "text",
    (
        "base: &base\n  server: https://k8s.example.test\n",
        "clusters:\n- name: c\n  cluster: &c\n    server: https://k8s.example.test\n"
        "- name: d\n  cluster: *c\n",
        "users:\n- name: u\n  user: !!python/object/apply:os.system ['id']\n",
    ),
    ids=("anchor", "alias", "python-tag"),
)
def test_yaml_anchors_aliases_and_tags_are_rejected(text: str) -> None:
    with pytest.raises(ValueError):
        reject_unsafe_kubeconfig(text)


@pytest.mark.parametrize("text", ("key: [unclosed\n", "a: b: c\n", "\t- tab\n"))
def test_invalid_yaml_is_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="valid YAML"):
        reject_unsafe_kubeconfig(text)


def test_the_rejection_never_echoes_the_kubeconfig() -> None:
    with pytest.raises(ValueError) as raised:
        reject_unsafe_kubeconfig(
            "users:\n- name: u\n  user:\n    exec:\n      command: CANARY-COMMAND\n"
        )
    assert "CANARY" not in str(raised.value)
    assert raised.value.__cause__ is None
