from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.monitoring.matching import parse_cpe


class SoftwareInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    vendor: str | None = Field(default=None, max_length=120)
    product: str | None = Field(default=None, max_length=120)
    installed_version: str | None = Field(default=None, max_length=100)
    cpe23: str | None = Field(default=None, max_length=512)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value):
        if not value.strip():
            raise ValueError("Software name is blank")
        return value.strip()

    @field_validator("vendor", "product", "installed_version", "cpe23")
    @classmethod
    def normalize(cls, value):
        return value.strip() or None if value is not None else None

    @model_validator(mode="after")
    def identifiers(self):
        if bool(self.vendor) != bool(self.product):
            raise ValueError("Supply both vendor and product, or neither")
        if self.cpe23:
            parsed = parse_cpe(self.cpe23)
            if parsed[3] in ("*", "-") or parsed[4] in ("*", "-"):
                raise ValueError("CPE vendor/product must be specific")
            if (
                self.installed_version
                and parsed[5] not in ("*", "-")
                and self.installed_version != parsed[5]
            ):
                raise ValueError("Installed version disagrees with CPE version")
            if self.vendor and (self.vendor.casefold(), self.product.casefold()) != (
                parsed[3].casefold(),
                parsed[4].casefold(),
            ):
                raise ValueError("CPE and vendor/product disagree")
        return self


class SoftwareOutput(SoftwareInput):
    model_config = ConfigDict(from_attributes=True)
    id: str
    created_at: datetime
    updated_at: datetime


class MonitoringPreferences(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    interval_seconds: int = Field(default=3600, ge=60, le=604800)
    sync_window_hours: int = Field(default=1, ge=1, le=2880)
    index_after_sync: bool = False


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_read: bool
