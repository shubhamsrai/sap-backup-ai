# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Pydantic data models and strict validators for SAP HANA backup operations."""

from __future__ import annotations

import os
import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

SID_RE = re.compile(r"^[A-Z][A-Z0-9]{2}$")
PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?$")
ZONE_RE = re.compile(r"^[a-z]+-[a-z]+[0-9]-[a-z]$")
INSTANCE_NUM_RE = re.compile(r"^[0-9]{2}$")
DISK_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
USERSTORE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_-]{0,127}$")
LOCATION_RE = re.compile(r"^[A-Za-z0-9-]{2,32}$")
CRON_FIELD_RE = re.compile(r"^[0-9*,/\-]+$")
TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(Z|[+-]\d{2}:\d{2}| UTC)?$"
)


STAGING_DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,180}$")
_FORBIDDEN_STAGING_ROOTS = frozenset(
    {
        "/",
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/boot",
        "/lib",
        "/lib64",
        "/proc",
        "/sys",
        "/dev",
    }
)


class BackupStrategy(str, Enum):  # noqa: UP042
    """Supported SAP database backup approaches on Google Cloud."""

    BACKINT_FULL_AND_LOG = "backint_full_and_log"
    HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG = (
        "hybrid_weekly_backint_daily_snapshot_log"
    )
    DAILY_SNAPSHOT_AND_BACKINT_LOG = "daily_snapshot_and_backint_log"
    NATIVE_DISK_GCS_PURGE = "native_disk_gcs_purge"


def normalize_backup_strategy(raw: str) -> BackupStrategy:
    """Normalize user or LLM strategy labels to a canonical BackupStrategy."""
    cleaned = raw.strip().lower().replace("-", "_").replace(" ", "_")
    aliases: dict[str, BackupStrategy] = {
        "option_a": BackupStrategy.BACKINT_FULL_AND_LOG,
        "a": BackupStrategy.BACKINT_FULL_AND_LOG,
        "1": BackupStrategy.BACKINT_FULL_AND_LOG,
        "backint_only": BackupStrategy.BACKINT_FULL_AND_LOG,
        "backint_full_and_log": BackupStrategy.BACKINT_FULL_AND_LOG,
        "option_b": BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        "b": BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        "2": BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        "hybrid": BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
        "weekly_backint_daily_snapshot": (
            BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG
        ),
        "hybrid_weekly_backint_daily_snapshot_log": (
            BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG
        ),
        "option_c": BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        "c": BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        "3": BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        "disk_snapshot_and_log": BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        "snapshot_only": BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        "daily_snapshot_and_backint_log": BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        "option_d": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "d": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "4": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "native_disk": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "native_disk_gcs_purge": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "native_sql_disk_gcs_purge": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "native_stage_gcs_purge": BackupStrategy.NATIVE_DISK_GCS_PURGE,
        "disk_to_gcs": BackupStrategy.NATIVE_DISK_GCS_PURGE,
    }
    if cleaned in aliases:
        return aliases[cleaned]
    return BackupStrategy(cleaned)


_WEEKDAY_MAP: dict[str, int] = {
    "sun": 0,
    "sunday": 0,
    "mon": 1,
    "monday": 1,
    "tue": 2,
    "tues": 2,
    "tuesday": 2,
    "wed": 3,
    "wednesday": 3,
    "thu": 4,
    "thurs": 4,
    "thursday": 4,
    "fri": 5,
    "friday": 5,
    "sat": 6,
    "saturday": 6,
}


def human_schedule_to_cron(expr: str) -> str:
    """Convert human-readable schedules (e.g. 'daily 02:30', 'weekly Sunday 01:00', 'monthly 15 01:00', '02:00') to 5-field cron."""
    raw = expr.strip()
    if not raw:
        return ""
    if len(raw.split()) == 5 and all(CRON_FIELD_RE.match(p) for p in raw.split()):
        return " ".join(raw.split())

    lower = raw.lower()
    time_m = re.search(r"\b(\d{1,2}):(\d{2})\s*(am|pm)?\b", lower)
    if not time_m:
        return raw
    hour = int(time_m.group(1))
    minute = int(time_m.group(2))
    ampm = time_m.group(3)
    if ampm == "pm" and hour < 12:
        hour += 12
    elif ampm == "am" and hour == 12:
        hour = 0
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Invalid schedule time in '{expr}'.")

    for day_tok, dow in _WEEKDAY_MAP.items():
        if re.search(rf"\b{day_tok}\b", lower):
            return f"{minute} {hour} * * {dow}"

    dom_m = re.search(
        r"\b(?:monthly|day)\s+(?:on\s+)?(?:the\s+)?(\d{1,2})(?:st|n[d]|rd|th)?\b", lower
    ) or re.search(r"\b(\d{1,2})(?:st|n[d]|rd|th)\s+of\b", lower)
    if dom_m:
        dom = int(dom_m.group(1))
        if not (1 <= dom <= 28):
            raise ValueError(
                f"Monthly day of month must be 1-28 (got {dom}) in '{expr}'."
            )
        return f"{minute} {hour} {dom} * *"

    if re.match(r"^(?:every\s+day|daily|at)?\s*\d{1,2}:\d{2}\s*(?:am|pm)?$", lower) or (
        "daily" in lower or "every day" in lower
    ):
        return f"{minute} {hour} * * *"

    return raw


def validate_cron_expression(expr: str) -> str:
    """Validate a standard 5-field cron expression (auto-converting human-readable schedules first)."""
    converted = human_schedule_to_cron(expr)
    parts = converted.strip().split()
    if len(parts) != 5:
        raise ValueError(
            f"Cron expression '{expr}' must have exactly 5 whitespace-separated fields "
            "(or a human-readable time like 'daily 02:00', 'weekly Sunday 01:00', 'monthly 1st 01:00')."
        )
    for part in parts:
        if not CRON_FIELD_RE.match(part):
            raise ValueError(f"Invalid cron token '{part}' in '{expr}'.")
    return " ".join(parts)


class SIDBackupConfig(BaseModel):
    """Validated multi-SID SAP HANA backup configuration."""

    gcp_project_id: str
    bucket_name: str
    sid: str
    vm_hostname: str
    zone: str
    instance_number: str = "00"
    secondary_vm_hostname: str = ""
    secondary_zone: str = ""
    data_disk_names: list[str] = Field(default_factory=list)
    backup_strategy: BackupStrategy
    daily_schedule_cron: str = ""
    weekly_schedule_cron: str = ""
    monthly_schedule_cron: str = ""
    timezone: str = "UTC"
    weekly_full_retention_count: int = 0
    daily_full_retention_count: int = 0
    monthly_full_retention_count: int = 0
    log_retention_days: int = 30
    weekly_bucket_name: str = ""
    monthly_bucket_name: str = ""
    weekly_storage_class: Literal["", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        ""
    )
    monthly_storage_class: Literal[
        "", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"
    ] = ""
    alert_notification_channel: str = ""
    scheduler_target: str = ""
    hdbuserstore_key: str = "BACKUP_KEY"
    folder_prefix: str = ""
    tenants: list[str] = Field(default_factory=list)
    create_bucket_if_missing: bool = False
    bucket_location: str = "US"
    bucket_storage_class: Literal["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        "STANDARD"
    )
    # Option D (All-DB Native SQL Disk Backup -> Copy to GCS -> Purge Old Disk Backups)
    db_engine: Literal["hana", "maxdb", "ase", "oracle", "db2", "mssql"] = "hana"
    staging_dir: str = "/backup"
    disk_retention_count: int = 1
    max_disk_usage_pct: int = 85

    @field_validator("staging_dir")
    @classmethod
    def _validate_staging_dir(cls, v: str) -> str:
        val = (v or "/backup").strip().rstrip("/") or "/backup"
        if (
            not STAGING_DIR_RE.match(val)
            or ".." in val
            or val in _FORBIDDEN_STAGING_ROOTS
        ):
            raise ValueError(
                f"Invalid staging_dir '{v}'. Must be a safe absolute backup path such as '/backup' or '/hana/backup/data'."
            )
        return val

    @field_validator("disk_retention_count")
    @classmethod
    def _validate_disk_retention_count(cls, v: int) -> int:
        if not (0 <= v <= 30):
            raise ValueError(
                f"disk_retention_count must be between 0 and 30 (got {v}; 0 = purge immediately after verified GCS copy)."
            )
        return v

    @field_validator("max_disk_usage_pct")
    @classmethod
    def _validate_max_disk_usage_pct(cls, v: int) -> int:
        if not (50 <= v <= 95):
            raise ValueError(f"max_disk_usage_pct must be between 50 and 95 (got {v}).")
        return v

    @property
    def resolved_weekly_bucket(self) -> str:
        """Return dedicated weekly bucket if configured, otherwise primary bucket."""
        return self.weekly_bucket_name or self.bucket_name

    @property
    def resolved_monthly_bucket(self) -> str:
        """Return dedicated monthly bucket if configured, otherwise primary bucket."""
        return self.monthly_bucket_name or self.bucket_name

    @property
    def all_unique_buckets(self) -> list[str]:
        """Return unique ordered list of all GCS buckets referenced by active tiers."""
        buckets = [self.bucket_name]
        if (
            self.weekly_schedule_cron or self.weekly_full_retention_count > 0
        ) and self.resolved_weekly_bucket not in buckets:
            buckets.append(self.resolved_weekly_bucket)
        if (
            self.monthly_schedule_cron or self.monthly_full_retention_count > 0
        ) and self.resolved_monthly_bucket not in buckets:
            buckets.append(self.resolved_monthly_bucket)
        return buckets

    @field_validator("sid")
    @classmethod
    def _validate_sid(cls, v: str) -> str:
        val = v.strip().upper()
        if not SID_RE.match(val):
            raise ValueError(
                f"Invalid SAP SID '{v}'. Must be 3 uppercase alphanumeric chars starting with a letter (e.g., PRD, QAS)."
            )
        return val

    @field_validator("gcp_project_id")
    @classmethod
    def _validate_project(cls, v: str) -> str:
        val = v.strip()
        if not PROJECT_ID_RE.match(val):
            raise ValueError(
                f"Invalid GCP project ID '{v}'. Must be 6-30 lowercase letters, digits, or hyphens."
            )
        return val

    @field_validator("bucket_name")
    @classmethod
    def _validate_bucket(cls, v: str) -> str:
        val = v.strip().removeprefix("gs://").rstrip("/")
        if not BUCKET_RE.match(val):
            raise ValueError(f"Invalid GCS bucket name '{v}'.")
        return val

    @field_validator("weekly_bucket_name", "monthly_bucket_name")
    @classmethod
    def _validate_optional_tier_bucket(cls, v: str) -> str:
        val = v.strip().removeprefix("gs://").rstrip("/")
        if not val:
            return ""
        if not BUCKET_RE.match(val):
            raise ValueError(f"Invalid tier GCS bucket name '{v}'.")
        return val

    @field_validator("vm_hostname", "secondary_vm_hostname")
    @classmethod
    def _validate_hostname(cls, v: str) -> str:
        val = v.strip().lower()
        if not val:
            return ""
        if not HOSTNAME_RE.match(val):
            raise ValueError(f"Invalid GCE VM hostname '{v}'.")
        return val

    @field_validator("zone", "secondary_zone")
    @classmethod
    def _validate_zone(cls, v: str) -> str:
        val = v.strip().lower()
        if not val:
            return ""
        if not ZONE_RE.match(val):
            raise ValueError(f"Invalid GCP zone '{v}' (expected e.g. us-central1-a).")
        return val

    @field_validator("instance_number")
    @classmethod
    def _validate_instance_num(cls, v: str) -> str:
        val = v.strip().zfill(2)
        if not INSTANCE_NUM_RE.match(val):
            raise ValueError(
                f"Invalid HANA instance number '{v}'. Must be 2 digits (00-99)."
            )
        return val

    @field_validator("data_disk_names")
    @classmethod
    def _validate_disks(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for disk in v:
            d = disk.strip().lower()
            if not d:
                continue
            if not DISK_RE.match(d):
                raise ValueError(f"Invalid GCE disk name '{disk}'.")
            cleaned.append(d)
        return cleaned

    @field_validator("hdbuserstore_key")
    @classmethod
    def _validate_userstore(cls, v: str) -> str:
        val = v.strip() or "BACKUP_KEY"
        if not USERSTORE_RE.match(val):
            raise ValueError(f"Invalid hdbuserstore key '{v}'.")
        return val

    @field_validator("folder_prefix")
    @classmethod
    def _validate_prefix(cls, v: str) -> str:
        val = v.strip().strip("/")
        if not val:
            return ""
        if ".." in val or not PREFIX_RE.match(val):
            raise ValueError(f"Invalid GCS folder_prefix '{v}'.")
        return val

    @field_validator("bucket_location")
    @classmethod
    def _validate_bucket_location(cls, v: str) -> str:
        val = v.strip() or "US"
        if not LOCATION_RE.match(val):
            raise ValueError(f"Invalid GCS bucket location '{v}'.")
        return val

    @field_validator(
        "daily_schedule_cron", "weekly_schedule_cron", "monthly_schedule_cron"
    )
    @classmethod
    def _validate_crons(cls, v: str) -> str:
        val = v.strip()
        if not val:
            return ""
        return validate_cron_expression(val)

    @model_validator(mode="after")
    def _validate_cross_fields(self) -> SIDBackupConfig:
        if not self.vm_hostname:
            raise ValueError("vm_hostname is required.")
        if not self.zone:
            raise ValueError("zone is required.")
        if self.secondary_vm_hostname and not self.secondary_zone:
            self.secondary_zone = self.zone

        if not self.folder_prefix:
            self.folder_prefix = f"sap-hana/{self.gcp_project_id}/{self.sid}"

        default_topic = (
            os.environ.get("SAP_HANA_BACKUP_PUBSUB_TOPIC", "").strip()
            or "sap-hana-backup-triggers"
        )
        raw_target = self.scheduler_target.strip()
        if not raw_target or raw_target.lower() == "pubsub":
            self.scheduler_target = (
                f"projects/{self.gcp_project_id}/topics/{default_topic}"
            )
        elif raw_target.lower() == "http_cloud_run":
            svc_url = os.environ.get("CLOUD_RUN_SERVICE_URL", "").strip().rstrip("/")
            self.scheduler_target = (
                f"{svc_url}/api/scheduler/trigger"
                if svc_url.startswith("https://")
                else f"projects/{self.gcp_project_id}/topics/{default_topic}"
            )

        if self.log_retention_days < 1:
            raise ValueError("log_retention_days must be at least 1 day.")
        if (
            self.daily_full_retention_count < 0
            or self.weekly_full_retention_count < 0
            or self.monthly_full_retention_count < 0
        ):
            raise ValueError("Retention counts cannot be negative.")

        # Validate each enabled tier has consistent schedule & retention count
        if self.daily_schedule_cron and self.daily_full_retention_count < 1:
            raise ValueError(
                "daily_full_retention_count must be >= 1 when daily_schedule_cron is configured."
            )
        if self.weekly_schedule_cron and self.weekly_full_retention_count < 1:
            raise ValueError(
                "weekly_full_retention_count must be >= 1 when weekly_schedule_cron is configured."
            )
        if self.monthly_schedule_cron and self.monthly_full_retention_count < 1:
            raise ValueError(
                "monthly_full_retention_count must be >= 1 when monthly_schedule_cron is configured."
            )
        if self.monthly_full_retention_count > 0 and not self.monthly_schedule_cron:
            raise ValueError(
                "monthly_schedule_cron is required when monthly_full_retention_count > 0 (e.g., '0 1 1 * *')."
            )

        uses_snapshot = self.backup_strategy in {
            BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG,
            BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG,
        }
        if uses_snapshot and not self.data_disk_names:
            raise ValueError(
                "data_disk_names is required when using HANA Disk Snapshot backup strategies (Option B or Option C)."
            )

        if (
            self.backup_strategy
            == BackupStrategy.HYBRID_WEEKLY_BACKINT_DAILY_SNAPSHOT_LOG
        ):
            if not self.weekly_schedule_cron or not self.daily_schedule_cron:
                raise ValueError(
                    "Option B (Hybrid) requires both weekly_schedule_cron (Backint) and daily_schedule_cron (Disk Snapshot)."
                )
            if (
                self.weekly_full_retention_count < 1
                or self.daily_full_retention_count < 1
            ):
                raise ValueError(
                    "Option B (Hybrid) requires weekly_full_retention_count >= 1 and daily_full_retention_count >= 1."
                )
        elif self.backup_strategy == BackupStrategy.DAILY_SNAPSHOT_AND_BACKINT_LOG:
            if not self.daily_schedule_cron:
                raise ValueError(
                    "Option C (Daily Disk Snapshot + Log) requires daily_schedule_cron."
                )
            if self.daily_full_retention_count < 1:
                raise ValueError("Option C requires daily_full_retention_count >= 1.")
        elif self.backup_strategy in {
            BackupStrategy.BACKINT_FULL_AND_LOG,
            BackupStrategy.NATIVE_DISK_GCS_PURGE,
        }:
            label = (
                "Option D (Native SQL Disk -> GCS -> Purge)"
                if self.backup_strategy == BackupStrategy.NATIVE_DISK_GCS_PURGE
                else "Option A (Backint Full + Log)"
            )
            if (
                not self.daily_schedule_cron
                and not self.weekly_schedule_cron
                and not self.monthly_schedule_cron
            ):
                raise ValueError(
                    f"{label} requires at least one full backup schedule (daily_schedule_cron, weekly_schedule_cron, or monthly_schedule_cron)."
                )
            if (
                self.daily_full_retention_count < 1
                and self.weekly_full_retention_count < 1
                and self.monthly_full_retention_count < 1
            ):
                raise ValueError(
                    f"{label} requires at least one retention count >= 1 (daily, weekly, or monthly)."
                )

        if (
            self.db_engine != "hana"
            and self.backup_strategy != BackupStrategy.NATIVE_DISK_GCS_PURGE
        ):
            raise ValueError(
                f"Database engine '{self.db_engine}' requires Option D ('native_disk_gcs_purge': Native SQL Disk Backup -> GCS Copy -> Disk Purge). Options A/B/C are SAP HANA-only."
            )

        # Operational PITR safety floor: log retention must cover at least the longest
        # operational full backup retention window (daily / weekly). Long-term monthly
        # archive backups are compliance full-restore points and do not force multi-year logs.
        weekly_days = self.weekly_full_retention_count * 7
        daily_days = self.daily_full_retention_count
        max_operational_full_days = max(weekly_days, daily_days)
        if self.log_retention_days < max_operational_full_days:
            raise ValueError(
                f"PITR safety error: log_retention_days ({self.log_retention_days}d) is shorter "
                f"than the longest operational full backup retention window ({max_operational_full_days}d). "
                "Increase log_retention_days so point-in-time recovery remains intact."
            )

        return self


class TopologyResult(BaseModel):
    """Discovered SAP HANA HA vs. standalone topology for a single SID."""

    sid: str
    gcp_project_id: str
    instance_number: str = "00"
    tenants: list[str] = Field(default_factory=lambda: ["SYSTEMDB"])
    deployment_type: Literal["HA", "STANDALONE"]
    cluster_health: Literal["HEALTHY", "DEGRADED", "SPLIT_BRAIN", "UNKNOWN"]
    hsr_mode: str = "none"
    hsr_status: str = "STANDALONE"
    primary_node: str
    primary_zone: str
    secondary_nodes: list[dict[str, str]] = Field(default_factory=list)
    hana_data_disks: list[str] = Field(default_factory=list)
    sap_agent_version: str = "3.7.0"
    source: Literal[
        "mock_fixture",
        "live_ssh",
        "zero_ssh_tls_sql_secret_manager",
        "outbound_telemetry_hub",
    ] = "mock_fixture"
    diagnostics: list[str] = Field(default_factory=list)
    discovered_userstore_keys: list[str] = Field(default_factory=list)
    resolution_tier: str = ""


class FleetVMRecord(BaseModel):
    """Inventory metadata for a GCE VM evaluated during fleet/SID discovery."""

    hostname: str
    zone: str
    status: str = "RUNNING"
    labels: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    disks: list[str] = Field(default_factory=list)
    data_disks: list[str] = Field(default_factory=list)
    explicit_sids: list[str] = Field(default_factory=list)
    discovered_sids: list[str] = Field(default_factory=list)
    hana_candidate_score: int = 0
    candidate_reasons: list[str] = Field(default_factory=list)


class SIDResolutionResult(BaseModel):
    """Structured result of resolving GCE VM(s) and HANA topology from a SAP SID."""

    sid: str
    gcp_project_id: str
    found: bool
    resolution_tier: Literal[
        "cache",
        "gcp_labels_metadata",
        "parallel_iap_probe",
        "dry_run_fixture",
        "not_found",
    ]
    primary_node: str = ""
    primary_zone: str = ""
    secondary_nodes: list[dict[str, str]] = Field(default_factory=list)
    matched_vms: list[str] = Field(default_factory=list)
    candidates_scanned: int = 0
    elapsed_ms: int = 0
    topology: TopologyResult | None = None
    recommended_label_commands: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class BackupProfileTemplate(BaseModel):
    """Reusable, standardized SAP HANA backup policy template for multi-SID fleets."""

    profile_id: str
    display_name: str
    description: str
    backup_strategy: BackupStrategy
    daily_schedule_cron: str = ""
    weekly_schedule_cron: str = ""
    monthly_schedule_cron: str = ""
    weekly_full_retention_count: int = 0
    daily_full_retention_count: int = 0
    monthly_full_retention_count: int = 0
    log_retention_days: int = 30
    weekly_storage_class: Literal["", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"] = (
        ""
    )
    monthly_storage_class: Literal[
        "", "STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"
    ] = ""
    scheduler_target: Literal["pubsub", "http_cloud_run"] = "pubsub"
    stagger_offset_minutes: int = 30
    db_engine: Literal["hana", "maxdb", "ase", "oracle", "db2", "mssql"] = "hana"
    staging_dir: str = "/backup"
    disk_retention_count: int = 1
    max_disk_usage_pct: int = 85


class BucketCheckResult(BaseModel):
    """Read-only GCS bucket existence and policy status."""

    gcp_project_id: str
    bucket_name: str
    exists: bool
    location: str = "US"
    storage_class: str = "STANDARD"
    uniform_bucket_level_access: bool = True
    existing_lifecycle_rule_count: int = 0
    source: Literal["mock_fixture", "live_gcs"] = "mock_fixture"


class RestoreRequest(BaseModel):
    """Validated restore / recovery request for Slice 1 intake -> Slice 2 handoff."""

    restore_scope: Literal["db_only", "vm_and_db"]
    source_sid: str
    source_vm_hostname: str
    source_gcp_project: str
    target_sid: str
    target_vm_hostname: str
    target_gcp_project: str
    db_operation_mode: Literal["restore", "recovery"]
    vm_operation_mode: Literal["restore", "recovery", "not_applicable"] = (
        "not_applicable"
    )
    recovery_timestamp_utc: str = ""
    restore_backup_source: Literal["backint", "disk_snapshot"] = "backint"
    source_snapshot_name: str = ""
    source_snapshot_group_name: str = ""
    data_disk_name: str = ""
    data_disk_zone: str = ""
    new_disk_name: str = ""
    new_disk_type: Literal[
        "",
        "pd-ssd",
        "pd-balanced",
        "pd-extreme",
        "hyperdisk-balanced",
        "hyperdisk-extreme",
    ] = ""
    restore_target_type: Literal["tenant_only", "full_system"] = "tenant_only"
    target_tenant_db: str = ""
    recovery_method: Literal[
        "pitr", "most_recent", "specific_backup_id", "snapshot_point"
    ] = "pitr"
    specific_backup_id: str = ""
    target_deployment_type: Literal["auto", "standalone", "ha_hsr_pacemaker"] = "auto"
    os_distro: Literal["sles", "rhel"] = "sles"
    secondary_vm_hostname: str = ""
    instance_number: str = "00"
    hsr_replication_mode: str = ""
    execution_mode: Literal["manual", "automated"] = "manual"

    @field_validator("source_sid", "target_sid")
    @classmethod
    def _val_sid(cls, v: str) -> str:
        val = v.strip().upper()
        if not SID_RE.match(val):
            raise ValueError(f"Invalid SAP SID '{v}'.")
        return val

    @field_validator("source_gcp_project", "target_gcp_project")
    @classmethod
    def _val_proj(cls, v: str) -> str:
        val = v.strip()
        if not PROJECT_ID_RE.match(val):
            raise ValueError(f"Invalid GCP project ID '{v}'.")
        return val

    @field_validator("source_vm_hostname", "target_vm_hostname")
    @classmethod
    def _val_vm(cls, v: str) -> str:
        val = v.strip().lower()
        if not HOSTNAME_RE.match(val):
            raise ValueError(f"Invalid VM hostname '{v}'.")
        return val

    @field_validator("secondary_vm_hostname")
    @classmethod
    def _val_sec_vm(cls, v: str) -> str:
        val = v.strip().lower()
        if val and not HOSTNAME_RE.match(val):
            raise ValueError(f"Invalid secondary VM hostname '{v}'.")
        return val

    @field_validator("target_tenant_db")
    @classmethod
    def _val_tenant(cls, v: str) -> str:
        val = v.strip().upper()
        if val and not re.match(r"^[A-Z][A-Z0-9_]{0,29}$", val):
            raise ValueError(f"Invalid target_tenant_db '{v}'.")
        return val

    @field_validator("specific_backup_id")
    @classmethod
    def _val_backup_id(cls, v: str) -> str:
        val = v.strip()
        if val and not re.match(r"^[0-9]{1,25}$", val):
            raise ValueError(
                f"Invalid specific_backup_id '{v}'. Expected numeric HANA BACKUP_ID."
            )
        return val

    @field_validator("instance_number")
    @classmethod
    def _val_inst(cls, v: str) -> str:
        val = (v.strip() or "00").zfill(2)
        if not re.match(r"^[0-9]{2}$", val):
            raise ValueError(f"Invalid instance_number '{v}'. Expected 2 digits.")
        return val

    @field_validator(
        "source_snapshot_name",
        "source_snapshot_group_name",
        "data_disk_name",
        "new_disk_name",
    )
    @classmethod
    def _val_gcp_resource_name(cls, v: str) -> str:
        val = v.strip().lower()
        if val and not re.match(r"^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$", val):
            raise ValueError(
                f"Invalid GCP disk/snapshot name '{v}'. Expected lowercase letters, digits, and hyphens."
            )
        return val

    @field_validator("data_disk_zone")
    @classmethod
    def _val_disk_zone(cls, v: str) -> str:
        val = v.strip().lower()
        if val and not ZONE_RE.match(val):
            raise ValueError(f"Invalid data_disk_zone '{v}'.")
        return val

    @model_validator(mode="after")
    def _val_restore(self) -> RestoreRequest:
        if (
            self.restore_scope == "vm_and_db"
            and self.vm_operation_mode == "not_applicable"
        ):
            raise ValueError(
                "For VM + DB restore, vm_operation_mode must be 'restore' or 'recovery' (VM is always restored/recovered first)."
            )
        if self.restore_scope == "db_only":
            self.vm_operation_mode = "not_applicable"
        if not self.target_tenant_db:
            self.target_tenant_db = self.target_sid
        if self.restore_backup_source == "disk_snapshot":
            if not self.source_snapshot_name and not self.source_snapshot_group_name:
                raise ValueError(
                    "source_snapshot_name (or source_snapshot_group_name for multi-disk) is required "
                    "for Disk Snapshot recovery (hanadiskrestore)."
                )
            # Disk snapshot replaces the entire /hana/data volume (SYSTEMDB + Tenants)
            self.restore_target_type = "full_system"
            if self.recovery_method == "specific_backup_id":
                self.recovery_method = "snapshot_point"
        if self.recovery_method == "specific_backup_id":
            if not self.specific_backup_id:
                raise ValueError(
                    "specific_backup_id is required when recovery_method is 'specific_backup_id'."
                )
        elif self.recovery_method == "snapshot_point":
            pass
        elif self.db_operation_mode == "recovery" and self.recovery_method == "pitr":
            ts = self.recovery_timestamp_utc.strip()
            if not ts:
                raise ValueError(
                    "recovery_timestamp_utc is required when db_operation_mode is 'recovery'."
                )
            if not TIMESTAMP_RE.match(ts):
                raise ValueError(
                    f"Invalid recovery_timestamp_utc '{ts}'. Use ISO-8601 / UTC format (e.g. '2026-11-26 14:30:00 UTC')."
                )
            self.recovery_timestamp_utc = ts
        elif self.db_operation_mode == "restore" and self.recovery_method == "pitr":
            if self.restore_backup_source == "disk_snapshot":
                self.recovery_method = "snapshot_point"
            else:
                self.recovery_method = (
                    "specific_backup_id" if self.specific_backup_id else "most_recent"
                )
        return self


class RCAResult(BaseModel):
    """Structured Root Cause Analysis output for a SAP HANA backup or restore failure."""

    sid: str
    gcp_project_id: str
    incident_type: Literal["backup", "restore"] = "backup"
    backup_type: Literal[
        "backint_full",
        "backint_log",
        "hana_disk_snapshot",
        "native_disk_gcs_purge",
        "restore_backint",
        "restore_disk_snapshot",
        "restore_hsr",
        "unknown",
    ]
    root_cause_category: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    summary: str
    matched_evidence: list[str]
    remediation_steps: list[str]
    safe_to_retry: bool
    pre_retry_fixes: list[str]
    recommended_retry_flags: list[str] = Field(default_factory=list)
    active_primary_node: str
    cluster_health: str
    hana_log_usage_pct: int | None = None
    diagnostics_source: str = "mock_fixture"
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
