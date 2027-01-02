"""Configuration: tunables from config.yaml, secrets from the environment / .env."""

from __future__ import annotations

import os
import re
import sys
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import AliasChoices, BaseModel, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from phishanalyzer.models import Level

DEFAULT_CONFIG_PATH = Path("config.yaml")


class SandboxUpload(StrEnum):
    NEVER = "never"
    ASK = "ask"
    ALWAYS = "always"


class MailboxKind(StrEnum):
    GMAIL = "gmail"
    OUTLOOK = "outlook"


class Thresholds(BaseModel):
    low: int = 20
    suspicious: int = 40
    high: int = 60
    critical: int = 80

    @model_validator(mode="after")
    def _ascending(self) -> Thresholds:
        values = [self.low, self.suspicious, self.high, self.critical]
        if values != sorted(values) or len(set(values)) != len(values):
            raise ValueError(
                "thresholds must be strictly ascending: low < suspicious < high < critical"
            )
        if self.low <= 0 or self.critical > 100:
            raise ValueError("thresholds must lie within 1-100")
        return self

    def level_for(self, score: int) -> Level:
        if score >= self.critical:
            return Level.CRITICAL
        if score >= self.high:
            return Level.HIGH
        if score >= self.suspicious:
            return Level.SUSPICIOUS
        if score >= self.low:
            return Level.LOW
        return Level.CLEAN


class Paths(BaseModel):
    db: Path = Path("data/phishanalyzer.db")
    # Downloaded threat lists (see intel/blocklists.py).
    lists: Path = Path("data/lists")
    reports: Path = Path("reports")
    gmail_credentials: Path = Path("credentials.json")
    gmail_token: Path = Path("token.json")
    outlook_token: Path = Path("outlook_token.bin")


class Outlook(BaseModel):
    # Application (client) ID of the app registered with Microsoft. Not a secret.
    client_id: str | None = None


class Dashboard(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8000


class Sandbox(BaseModel):
    """Hybrid Analysis detonation of attachments no service has seen before.

    Whether files may be uploaded at all is the top-level `sandbox_upload` setting.
    """

    # 120 = Windows 7 64-bit, 100/110 = Windows 7 32-bit, 300 = Linux (Ubuntu, 64-bit).
    environment_id: int = 120
    max_file_mb: int = Field(default=20, ge=1, le=100)
    # Give up on a submitted job after this long.
    timeout_minutes: int = Field(default=45, ge=5)
    poll_interval_seconds: int = Field(default=30, ge=10)
    # Hybrid Analysis option: allow the sample to be shared with third parties.
    share_third_party: bool = False


class Intel(BaseModel):
    """Threat-intel lookups. Each service is enabled by its API key in .env."""

    timeout_seconds: float = Field(default=10, gt=0)
    # Unique link hosts checked per email (URLhaus, Spamhaus DBL).
    max_hosts_per_email: int = Field(default=10, ge=0)
    # VirusTotal's free tier allows 4 lookups/min and 500/day: attachments come first,
    # then at most this many links per email.
    vt_max_urls_per_email: int = Field(default=2, ge=0)
    cache_hours: float = Field(default=12, ge=0)
    # rspamd normal worker, e.g. http://localhost:11333 (see README). Off when empty.
    rspamd_url: str | None = None
    # Download free threat lists and compare emails with them on this computer.
    blocklists: bool = True
    # Also keep a list of domains registered in the last week, about 60 MB on disk.
    # Needs blocklists to be on.
    new_domains: bool = True
    # Ask PSBL over DNS about the sending IP. Off by default because it sends the IP out.
    psbl: bool = False
    # Ask domain registries how old the sender's and link domains are. Off by default because
    # it sends those domain names out.
    domain_age: bool = False
    # Let the antivirus on this Windows computer check attachments. Does nothing elsewhere.
    antivirus: bool = True


class Reports(BaseModel):
    """HTML/PDF incident reports, written to `paths.reports`."""

    # Emails at or above this level get a report automatically.
    min_level: Level = Level.CRITICAL
    pdf: bool = True


class AiSummary(BaseModel):
    """Plain-language analyst summary written by Claude for each report.

    Needs ANTHROPIC_API_KEY (or an `ant auth login` profile). The verdict itself is never
    decided by the model: it only explains the findings the analyzers produced.
    """

    enabled: bool = True
    model: str = "claude-opus-5-5"
    effort: str = Field(default="low", pattern="^(low|medium|high|xhigh|max)$")
    timeout_seconds: float = Field(default=90, gt=0)
    # Characters of the (redacted) message body the model may read.
    max_excerpt_chars: int = Field(default=1500, ge=0, le=10_000)


# The free plans behind these keys don't allow commercial use (see docs/THREAT_INTEL.md), so they
# stay off in the installed app, which is the version we sell
NON_COMMERCIAL = (
    "urlhaus_auth_key",
    "virustotal_api_key",
    "hybrid_analysis_api_key",
    "abuseipdb_api_key",
    "spamhaus_dqs_key",
)
# What those services report, to recognize it in results saved before the app was installed
NON_COMMERCIAL_SIGNALS = re.compile(
    r"urls\.urlhaus_|\.vt_|\.sandbox_|\.ip_abuse_reports|\.\w+_blocklisted|\.link_domain_abused"
)


def choices_file(settings: Settings) -> Path:
    """Where the app's own screens save what the person picked."""
    return settings.paths.db.parent / "choices.json"


def is_installed_app() -> bool:
    """True in the packed Windows program. PyInstaller sets this, a config file can't."""
    return bool(getattr(sys, "frozen", False))


class Secrets(BaseSettings):
    """API keys. All optional: a missing key disables that integration."""

    model_config = SettingsConfigDict(
        env_prefix="PHISH_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    urlhaus_auth_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    hybrid_analysis_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    spamhaus_dqs_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("ANTHROPIC_API_KEY", "PHISH_ANTHROPIC_API_KEY"),
    )


class Person(BaseModel):
    """Somebody in the company whose name scammers may use."""

    name: str = Field(max_length=100)
    # every address this person really writes from
    emails: list[str] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def _usable(self) -> Person:
        # one first name would match far too many people
        letters = [w for w in self.name.split() if any(c.isalpha() for c in w)]
        # Chinese, Japanese and Korean names are often written without a space
        no_space = len(letters) == 1 and len(letters[0]) > 1 and letters[0][0] >= "\u3040"
        if len(letters) < 2 and not no_space:
            raise ValueError("people: give the first and last name")
        # something before the @, a dot after it, and no spaces
        parts = [e.split("@") for e in self.emails]
        if any(len(p) != 2 or not p[0] or "." not in p[1] or " " in "".join(p) for p in parts):
            raise ValueError("people: this is not an email address")
        return self


class Settings(BaseModel):
    mailbox: MailboxKind = MailboxKind.GMAIL
    poll_interval_seconds: int = Field(default=60, ge=10)
    backfill_count: int = Field(default=25, ge=0)
    dry_run: bool = False
    label_prefix: str = "Phish"
    quarantine_critical: bool = False
    # Names that only these addresses may use (see analyzers/people.py).
    people: list[Person] = Field(default_factory=list, max_length=200)
    # Delete results and reports after this many days. 0 keeps them forever.
    keep_days: int = Field(default=90, ge=0, le=3650, strict=True)
    # Ask GitHub once a day if there is a newer version. Only the installed app does this.
    check_updates: bool = True
    sandbox_upload: SandboxUpload = SandboxUpload.NEVER
    thresholds: Thresholds = Field(default_factory=Thresholds)
    vt_malicious_threshold: int = Field(default=3, ge=1)
    weights: dict[str, int] = Field(default_factory=dict)
    paths: Paths = Field(default_factory=Paths)
    outlook: Outlook = Field(default_factory=Outlook)
    dashboard: Dashboard = Field(default_factory=Dashboard)
    intel: Intel = Field(default_factory=Intel)
    sandbox: Sandbox = Field(default_factory=Sandbox)
    reports: Reports = Field(default_factory=Reports)
    ai_summary: AiSummary = Field(default_factory=AiSummary)
    secrets: Secrets = Field(default_factory=Secrets, exclude=True)

    def configured_integrations(self) -> dict[str, bool]:
        """Which external integrations are enabled (have a key / URL set)."""
        integrations = {
            name.removesuffix("_api_key").removesuffix("_auth_key").removesuffix("_key"): (
                self.secret(name) is not None
            )
            for name, _ in self.secrets
        }
        integrations["rspamd"] = bool(self.intel.rspamd_url)
        return integrations

    def secret(self, name: str) -> str | None:
        """Value of an API key from Secrets, or None when unset, empty or not allowed."""
        if name in NON_COMMERCIAL and is_installed_app():
            return None
        return self._saved_key(name)

    def ignored_keys(self) -> list[str]:
        """Keys the user filled in that this version may not use."""
        if not is_installed_app():
            return []
        return [name for name in NON_COMMERCIAL if self._saved_key(name)]

    def _saved_key(self, name: str) -> str | None:
        value: SecretStr | None = getattr(self.secrets, name)
        return value.get_secret_value() or None if value is not None else None


def load_settings(config_path: Path | None = None, secrets: Secrets | None = None) -> Settings:
    """Load config.yaml (if present) and secrets from the environment / .env.

    An explicitly given config_path must exist; the default config.yaml is optional.
    """
    path = config_path or DEFAULT_CONFIG_PATH
    data: dict[str, Any] = {}
    if path.exists():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ValueError(f"{path}: expected a mapping at the top level")
            data = loaded
    elif config_path is not None:
        raise FileNotFoundError(path)
    settings = Settings(**data, secrets=secrets if secrets is not None else Secrets())
    # The Windows program picks a free port each time it starts, and passes it on this way
    if port := os.environ.get("PHISH_DASHBOARD_PORT"):
        settings.dashboard.port = int(port)
    return settings
