"""Mock pyoaev modules before any netexec contracts code is imported.

The installed pyoaev version may not match the one used at development time.
We replace the relevant pyoaev sub-modules with MagicMock-based stubs so that
pure-logic tests (parse_contract_id, build_command, etc.) can run without the
real pyoaev SDK.
"""

import importlib.util
import sys
from pathlib import Path
from unittest.mock import MagicMock


def _real_types_module():
    """The callback actions and statuses the tests compare: load the real enums without
    importing the rest of pyoaev."""
    package_dir = Path(importlib.util.find_spec("pyoaev").submodule_search_locations[0])
    spec = importlib.util.spec_from_file_location(
        "pyoaev.signatures.types", package_dir / "signatures" / "types.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_types = _real_types_module()

# Build a module-like MagicMock that allows arbitrary attribute access and
# `from module import SomeClass` statements.
for mod_path in (
    "pyoaev",
    "pyoaev.contracts",
    "pyoaev.contracts.contract_config",
    "pyoaev.contracts.contract_output",
    "pyoaev.contracts.contract_utils",
    "pyoaev.security_domain",
    "pyoaev.security_domain.types",
    "pyoaev.helpers",
    "pyoaev.apis",
    "pyoaev.apis.inputs",
    "pyoaev.apis.inputs.search",
    "pyoaev.client",
    "pyoaev.config",
    "pyoaev.configuration",
    "pyoaev.signatures",
    "pyoaev.signatures.signature_manager",
    "pyoaev.signatures.models",
):
    sys.modules[mod_path] = MagicMock()
sys.modules["pyoaev.signatures.types"] = _types
