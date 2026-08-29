"""Cloud Logging checks (3 checks).

Note on scope: GCP's Admin Activity audit logs are always-on and cannot be
disabled or configured, so there is no equivalent of an AWS-style "activity
logging disabled" check. LOG-03 checks log-bucket retention instead, which is
the actually-configurable setting that matters for incident investigation
(and for how far back SM-02's stale-secret check can look).
"""

import logging

from google.api_core.exceptions import GoogleAPIError
from google.cloud.logging_v2.services.config_service_v2 import ConfigServiceV2Client

from gcp_session import audit_log_types_enabled, error_reason
from models import Finding, Severity, unable_to_verify

logger = logging.getLogger("gcpguard")

CATEGORY = "logging"
SENSITIVE_SERVICES = {
    "secretmanager.googleapis.com": "Secret Manager",
    "storage.googleapis.com": "Cloud Storage",
}
REQUIRED_LOG_TYPES = {"DATA_READ", "DATA_WRITE"}
SYSTEM_SINK_NAMES = {"_Default", "_Required"}
MIN_RECOMMENDED_RETENTION_DAYS = 400


# --- Check LOG-01: Data Access audit logs not enabled for sensitive services


def check_data_access_logging(policy, project_id: str) -> list[Finding]:
    check_id = "LOG-01"
    title = "Data Access audit logs not fully enabled for a sensitive service"
    findings: list[Finding] = []

    for service, friendly_name in SENSITIVE_SERVICES.items():
        enabled = audit_log_types_enabled(policy, service)
        missing = REQUIRED_LOG_TYPES - enabled
        if missing:
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.HIGH,
                    title=title,
                    resource_id=service,
                    location="global",
                    description=f"{friendly_name} ({service}) is missing Data Access log "
                    f"type(s) {', '.join(sorted(missing))} in the project's audit config, so "
                    "reads/writes against it are not fully captured in Cloud Logging.",
                    remediation="Add an auditConfigs entry for this service enabling DATA_READ "
                    "and DATA_WRITE in the project's IAM policy (Console: IAM > Audit Logs).",
                )
            )
    return findings


# --- Check LOG-02: no export sink to a durable destination -----------------


def check_log_sinks(config_client: ConfigServiceV2Client, project_id: str) -> list[Finding]:
    check_id = "LOG-02"
    title = "No log sink exporting to a durable, external destination"

    try:
        sinks = list(config_client.list_sinks(request={"parent": f"projects/{project_id}"}))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    custom_sinks = [s for s in sinks if s.name not in SYSTEM_SINK_NAMES]
    if not custom_sinks:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.MEDIUM,
                title=title,
                resource_id="project",
                location="global",
                description="Only the built-in system sink(s) exist; logs stay in Cloud "
                "Logging's own retention window with no export to BigQuery, Cloud Storage, "
                "or Pub/Sub for longer-term retention or downstream security monitoring.",
                remediation="Create a log sink exporting at least security-relevant logs "
                "(Data Access logs, audit logs) to a BigQuery dataset or a locked/retention-"
                "configured Cloud Storage bucket.",
            )
        ]
    return []


# --- Check LOG-03: short log-bucket retention -------------------------------


def check_log_bucket_retention(config_client: ConfigServiceV2Client, project_id: str) -> list[Finding]:
    check_id = "LOG-03"
    title = "Log bucket retention period is short"
    findings: list[Finding] = []

    try:
        buckets = list(config_client.list_buckets(request={"parent": f"projects/{project_id}/locations/-"}))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    for bucket in buckets:
        if bucket.retention_days < MIN_RECOMMENDED_RETENTION_DAYS:
            bucket_id = bucket.name.rsplit("/", 1)[-1]
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.LOW,
                    title=title,
                    resource_id=bucket.name,
                    location=bucket.name.split("/locations/")[-1].split("/")[0],
                    description=f"Log bucket '{bucket_id}' retains logs for only "
                    f"{bucket.retention_days} days (recommended: >= "
                    f"{MIN_RECOMMENDED_RETENTION_DAYS}), limiting how far back incident "
                    "investigations and staleness checks (e.g. SM-02) can look.",
                    remediation=f"Increase the bucket's retention period to at least "
                    f"{MIN_RECOMMENDED_RETENTION_DAYS} days if cost allows, or export to "
                    "BigQuery/GCS for longer retention.",
                )
            )
    return findings


# --- Orchestration -----------------------------------------------------------


def run_logging_checks(project_id: str, credentials, policy) -> list[Finding]:
    config_client = ConfigServiceV2Client(credentials=credentials)

    findings: list[Finding] = []
    findings.extend(check_data_access_logging(policy, project_id))
    findings.extend(check_log_sinks(config_client, project_id))
    findings.extend(check_log_bucket_retention(config_client, project_id))
    return findings
