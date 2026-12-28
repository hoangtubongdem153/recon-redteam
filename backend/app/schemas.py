import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

NUCLEI_PRESETS = ("technology", "exposure", "misconfiguration", "vulnerability", "tls_dns")


class NucleiAdvanced(BaseModel):
    headless: bool = False
    oast: bool = False
    code: bool = False
    dast: bool = False


class Policy(BaseModel):
    max_hosts: int = Field(default=500, ge=1, le=10000)
    max_urls: int = Field(default=2000, ge=1, le=100000)
    max_web_origins: int = Field(default=40, ge=1, le=1000)
    max_port_hosts: int = Field(default=20, ge=1, le=500)
    http_rate_per_second: int = Field(default=5, ge=1, le=100)
    katana_max_pages_per_domain: int = Field(default=150, ge=1, le=5000)
    katana_crawl_minutes: int = Field(default=10, ge=1, le=60)
    katana_max_response_kb: int = Field(default=1024, ge=64, le=10240)
    path_rate_per_second: int = Field(default=2, ge=1, le=50)
    port_rate_per_second: int = Field(default=100, ge=1, le=1000)
    nuclei_timeout_minutes: int = Field(default=120, ge=5, le=480)
    allow_port_scan: bool = False
    allow_service_scan: bool = False
    allow_path_scan: bool = False
    allow_nuclei: bool = False
    nuclei_mode: Literal["preset", "default", "manual"] = "preset"
    nuclei_presets: list[Literal["technology", "exposure", "misconfiguration", "vulnerability", "tls_dns"]] = Field(
        default_factory=lambda: list(NUCLEI_PRESETS[:4]), max_length=5)
    nuclei_advanced: NucleiAdvanced = Field(default_factory=NucleiAdvanced)
    nuclei_template_ids: list[str] = Field(default_factory=list, max_length=30)
    excluded_path_prefixes: list[str] = Field(default_factory=lambda: ["/logout", "/signout", "/delete", "/checkout"])

    @field_validator("nuclei_template_ids")
    @classmethod
    def safe_template_ids(cls, values: list[str]) -> list[str]:
        if any(not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) for value in values):
            raise ValueError("Template IDs may contain only letters, numbers, hyphens and underscores")
        return values

    @model_validator(mode="before")
    @classmethod
    def legacy_template_mode(cls, value):
        if isinstance(value, dict) and "nuclei_mode" not in value and value.get("nuclei_template_ids"):
            return {**value, "nuclei_mode": "manual"}
        return value

    @model_validator(mode="after")
    def validate_nuclei_choice(self):
        if self.allow_nuclei and self.nuclei_mode == "preset" and not self.nuclei_presets:
            raise ValueError("Select at least one Nuclei preset")
        if self.allow_nuclei and self.nuclei_mode == "manual" and not self.nuclei_template_ids:
            raise ValueError("Manual Nuclei mode requires template IDs")
        if len(set(self.nuclei_presets)) != len(self.nuclei_presets):
            raise ValueError("Duplicate Nuclei presets")
        return self


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    root_domain: str = Field(min_length=3, max_length=253)
    allow_domains: list[str] = Field(default_factory=list)
    deny_domains: list[str] = Field(default_factory=list)
    allow_ips: list[str] = Field(default_factory=list)
    policy: Policy = Field(default_factory=Policy)

    @field_validator("root_domain")
    @classmethod
    def normalize_domain(cls, value: str) -> str:
        return value.strip().lower().rstrip(".")


class ProjectEdit(ProjectIn):
    active: bool = True


class ProjectOut(ProjectIn):
    id: str
    active: bool
    created_at: datetime


class ScanIn(BaseModel):
    profile: Literal["passive", "standard", "deep"] = "standard"


class ScheduleIn(BaseModel):
    profile: Literal["passive", "standard", "deep"] = "standard"
    interval_minutes: int = Field(ge=60, le=525600)
    enabled: bool = True
