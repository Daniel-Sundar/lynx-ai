"""Pydantic v2 request and response schemas for LYNX AI API v1."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator

from app.core.passwords import check_password_strength


# -------------------- Auth & Users --------------------

class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    department: str = Field(default="Security Operations", max_length=100)


    @model_validator(mode="after")
    def _strong_password(self) -> RegisterRequest:
        check_password_strength(self.password, self.email, self.full_name)
        return self


class AdminUserUpdate(BaseModel):
    role: Literal["admin", "analyst", "viewer"] | None = None
    is_active: bool | None = None


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10)


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    full_name: str
    role: str
    department: str
    is_active: bool
    theme_preference: str
    notifications_enabled: bool
    last_login_at: datetime | None = None
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class UserUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    department: str | None = Field(default=None, max_length=100)
    theme_preference: Literal["dark", "slate"] | None = None
    notifications_enabled: bool | None = None


# -------------------- AI Analysis --------------------

class URLAnalyzeRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    enrich_intelligence: bool = False


class EmailAnalyzeRequest(BaseModel):
    subject: str = Field(default="", max_length=500)
    body: str = Field(min_length=3, max_length=30000)
    sender: str | None = Field(default=None, max_length=255)
    urls: list[str] = Field(default_factory=list, max_length=30)


class BehaviorEventInput(BaseModel):
    actor_id: str = Field(min_length=1, max_length=128)
    event_type: Literal[
        "login", "failed_auth", "session_activity", "resource_access", "privilege_check", "data_export"
    ] = "login"
    resource: str = Field(default="application", max_length=255)
    source_ip: str | None = Field(default=None, max_length=64)
    failed_login_count: int = Field(default=0, ge=0, le=10000)
    hour_of_day: float = Field(default=12.0, ge=0.0, lt=24.0)
    session_duration_minutes: float = Field(default=30.0, ge=0.0, le=1440.0)
    access_frequency_per_hour: float = Field(default=10.0, ge=0.0, le=10000.0)
    unique_resources_accessed: int = Field(default=3, ge=0, le=10000)
    bytes_transferred_mb: float = Field(default=2.0, ge=0.0, le=1000000.0)
    event_timestamp: datetime | None = None
    is_synthetic: bool = False


class CombinedAnalyzeRequest(BaseModel):
    text: str | None = Field(default=None, max_length=30000)
    url: str | None = Field(default=None, max_length=2048)
    email_subject: str | None = Field(default=None, max_length=500)
    email_body: str | None = Field(default=None, max_length=30000)
    email_sender: str | None = Field(default=None, max_length=255)
    behavior_event: BehaviorEventInput | None = None
    enrich_intelligence: bool = False


# -------------------- Threat Intelligence --------------------

class IntelLookupRequest(BaseModel):
    indicator_type: Literal["url", "domain", "ip"]
    value: str = Field(min_length=2, max_length=2048)
    authorize_external_lookup: bool = False


# -------------------- Incidents --------------------

IncidentStatus = Literal["New", "Investigating", "Contained", "Resolved", "False Positive"]
SeverityLevel = Literal["low", "moderate", "high", "critical"]


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=5000)
    severity: SeverityLevel = "moderate"
    category: str = Field(default="General", max_length=64)
    source: str = Field(default="LYNX AI Scanner", max_length=80)
    related_analysis_id: str | None = None
    assigned_user_id: str | None = None
    related_indicators: list[str] = Field(default_factory=list, max_length=50)
    is_synthetic: bool = False


class IncidentUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    status: IncidentStatus | None = None
    severity: SeverityLevel | None = None
    category: str | None = Field(default=None, max_length=64)
    assigned_user_id: str | None = None
    resolution_notes: str | None = Field(default=None, max_length=5000)


class IncidentNoteRequest(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


# -------------------- Copilot --------------------

class CopilotChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    conversation_id: str | None = None
    context_analysis_id: str | None = None
    context_incident_id: str | None = None


# -------------------- Simulator --------------------

class SimulationRunRequest(BaseModel):
    scenario_key: str = Field(min_length=2, max_length=80)


# -------------------- Reports --------------------

class ReportGenerateRequest(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    report_type: Literal["executive", "incident", "analysis", "threat_summary"] = "executive"
    format: Literal["pdf", "json"] = "pdf"
    incident_id: str | None = None
    analysis_id: str | None = None
    include_synthetic: bool = True
