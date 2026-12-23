"""
The `Context` model is the other half of every evaluation alongside a
package's license (see core/evaluator.py) — it describes how *you* actually
deploy software (who pays, who sees the UI, where it runs, do you compete
with the vendor) so the same license can be SAFE under one context and
CRITICAL under another. Every field here corresponds 1:1 to a dotted path
the rules DSL can reference in a condition (see license_db/loader.py's
_validate_dotted_path) and to a question in the interactive rule wizard
(rules_wizard.py).
"""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from obligo.errors import ObligoError


class Company(BaseModel):
    model_config = ConfigDict(extra="forbid")

    employee_count: int
    total_funding_usd: int


class Context(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deployment_model: Literal["internal", "saas", "distributed", "embedded"]
    company: Company

    runs_on_customer_hardware: bool = False
    customers_see_ui: bool = False
    customers_pay: bool = False
    you_are_the_operator: bool = True
    you_distribute_modified_version: bool = False
    you_compete_with_vendor: bool = False
    users_interact_over_network: bool = False
    source_is_proprietary: bool = True

    # Added beyond the original spec to cover BSL/Elastic-2.0 rules.
    you_offer_as_managed_service: bool = False
    you_compete_with_elastic: bool = False

    # fnmatch glob patterns (e.g. "n8n*") naming packages you actually modify
    # or distribute yourself. `you_distribute_modified_version` alone is too
    # coarse: applied globally it makes GPL/AGPL fire against every OS-level
    # package (busybox, bash, git) in a Docker image, not just the software
    # you actually forked. A package matching one of these patterns is always
    # treated as modified/distributed by you, regardless of ecosystem;
    # ecosystem="os" packages default to NOT modified unless listed here.
    modified_packages: list[str] = Field(default_factory=list)


def load_context(path: Path) -> Context:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ObligoError(f"Context file not found: {path}") from exc
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ObligoError(f"Could not parse {path} as YAML: {exc}") from exc

    if raw is None:
        raw = {}

    try:
        return Context.model_validate(raw)
    except ValidationError as exc:
        messages = []
        for err in exc.errors():
            field = ".".join(str(p) for p in err["loc"]) or "<root>"
            messages.append(f"  - {field}: {err['msg']}")
        raise ObligoError(
            f"Invalid context file {path}:\n" + "\n".join(messages)
        ) from exc
