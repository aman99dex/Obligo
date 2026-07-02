from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from licenseguard.errors import LicenseGuardError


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
        raw = yaml.safe_load(path.read_text())
    except FileNotFoundError as exc:
        raise LicenseGuardError(f"Context file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise LicenseGuardError(f"Could not parse {path} as YAML: {exc}") from exc

    if raw is None:
        raw = {}

    try:
        return Context.model_validate(raw)
    except ValidationError as exc:
        messages = []
        for err in exc.errors():
            field = ".".join(str(p) for p in err["loc"]) or "<root>"
            messages.append(f"  - {field}: {err['msg']}")
        raise LicenseGuardError(
            f"Invalid context file {path}:\n" + "\n".join(messages)
        ) from exc
