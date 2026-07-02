from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class Package(BaseModel):
    name: str
    version: str | None = None
    raw_license: str | None = None
    license_id: str = ""
    ecosystem: Literal["npm", "pip", "go", "docker", "os", "vendored"]
    source: str
    path: str | None = None


class SBOM(BaseModel):
    packages: list[Package] = Field(default_factory=list)
    scan_target: str
    scanned_at: datetime
    scanner: str
    compose_images: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
