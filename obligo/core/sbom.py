"""
The data model every scanner produces and the evaluator consumes: a
`Package` per dependency (name/version/license, which ecosystem it came
from) rolled up into one `SBOM` per scan. Every scanner in scanner/ returns
`list[Package]` or a full `SBOM` in exactly this shape, regardless of which
external tool it shelled out to — this is the seam that keeps the evaluator
ecosystem-agnostic.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class Package(BaseModel):
    name: str
    version: str | None = None
    raw_license: str | None = None
    license_id: str = ""
    ecosystem: Literal[
        "npm", "pip", "go", "composer", "cargo", "nuget", "bundler", "maven", "docker", "os",
        "vendored",
    ]  # fmt: skip
    source: str
    path: str | None = None
    # Needed only to build or test the project, so never shipped to anyone.
    dev: bool = False
    # From git or a private registry: the name is never sent to a public one.
    private: bool = False
    # Go only: the main module of the binary this module was compiled into.
    main_module: str | None = None
    # A program of its own (True) or a library in the user's program (False).
    # None: decided by the ecosystem, see evaluator._violations().
    standalone: bool | None = None


class SBOM(BaseModel):
    packages: list[Package] = Field(default_factory=list)
    scan_target: str
    scanned_at: datetime
    scanner: str
    compose_images: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
