import os
from pathlib import Path

import pytest

from licenseguard.core.context import Company, Context
from licenseguard.license_db.loader import load_rules

# license-checker is commonly installed to a user npm prefix (e.g. when the
# global default prefix isn't writable) rather than a system PATH directory —
# make sure tests see it regardless of the invoking shell's PATH.
_npm_global_bin = str(Path.home() / ".npm-global" / "bin")
if _npm_global_bin not in os.environ.get("PATH", ""):
    os.environ["PATH"] = _npm_global_bin + os.pathsep + os.environ.get("PATH", "")


@pytest.fixture(scope="session")
def rules():
    return load_rules()


def make_context(**overrides) -> Context:
    defaults = dict(
        deployment_model="internal",
        company=Company(employee_count=15, total_funding_usd=2_000_000),
    )
    defaults.update(overrides)
    return Context(**defaults)
