"""Cloud Storage checks (4 checks).

check_missing_audit_logging (GCS-02) checks the same project audit config as
LOG-01 but scoped to why it matters for Storage specifically -- both surface
the same underlying gap deliberately, since a missing audit-log config is
exactly the misconfiguration this project's checks exist to catch from more
than one angle.
"""

import logging

from google.api_core.exceptions import GoogleAPIError
from google.cloud import storage

from gcp_session import audit_log_types_enabled, error_reason
from models import Finding, Severity, unable_to_verify

logger = logging.getLogger("gcpguard")

CATEGORY = "storage"
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


# --- Check GCS-01: bucket IAM grants allUsers / allAuthenticatedUsers ------


def check_public_buckets(client: storage.Client, bucket, location: str) -> list[Finding]:
    check_id = "GCS-01"
    title = "Bucket IAM policy grants public access"

    try:
        policy = client.get_bucket(bucket.name).get_iam_policy(requested_policy_version=3)
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, bucket.name, location, error_reason(exc))]

    public_roles = set()
    for binding in policy.bindings:
        members = binding.get("members", set())
        if members & PUBLIC_MEMBERS:
            public_roles.add(binding.get("role", "unknown"))

    if public_roles:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.CRITICAL,
                title=title,
                resource_id=bucket.name,
                location=location,
                description=f"Bucket '{bucket.name}' grants allUsers or allAuthenticatedUsers "
                f"the role(s): {', '.join(sorted(public_roles))}.",
                remediation="Remove allUsers/allAuthenticatedUsers from the bucket's IAM "
                "policy, and enable public access prevention on the bucket/project.",
            )
        ]
    return []


# --- Check GCS-02: missing Data Access audit logging for Storage -----------


def check_missing_audit_logging(policy, project_id: str) -> list[Finding]:
    check_id = "GCS-02"
    title = "Data Access audit logging not enabled for Cloud Storage"

    missing = {"DATA_READ", "DATA_WRITE"} - audit_log_types_enabled(policy, "storage.googleapis.com")
    if missing:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.HIGH,
                title=title,
                resource_id="project",
                location="global",
                description=f"Project-wide Data Access audit logging for storage.googleapis.com "
                f"is missing log type(s) {', '.join(sorted(missing))}, so object reads/writes "
                "are not captured in Cloud Logging.",
                remediation="Enable DATA_READ and DATA_WRITE audit logs for storage.googleapis.com "
                "in the project's IAM audit config.",
            )
        ]
    return []


# --- Check GCS-03: uniform bucket-level access disabled ---------------------


def check_uniform_bucket_level_access(bucket, location: str) -> list[Finding]:
    check_id = "GCS-03"
    title = "Uniform bucket-level access is disabled"

    if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.MEDIUM,
                title=title,
                resource_id=bucket.name,
                location=location,
                description=f"Bucket '{bucket.name}' still allows legacy per-object ACLs "
                "alongside IAM, making access harder to audit and easier to misconfigure.",
                remediation="Enable uniform bucket-level access so all access is governed "
                "solely by IAM policy.",
            )
        ]
    return []


# --- Check GCS-04: no retention policy set -----------------------------------


def check_retention_policy(bucket, location: str) -> list[Finding]:
    check_id = "GCS-04"
    title = "Bucket has no retention policy set"

    if bucket.retention_period is None:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.LOW,
                title=title,
                resource_id=bucket.name,
                location=location,
                description=f"Bucket '{bucket.name}' has no retention policy, so objects "
                "(and their audit trail) can be deleted or overwritten with no minimum "
                "retention guarantee.",
                remediation="Set a retention policy appropriate to the bucket's data (and "
                "lock it, if the requirement is regulatory) via bucket.retention_period.",
            )
        ]
    return []


# --- Orchestration -----------------------------------------------------------


def run_storage_checks(project_id: str, credentials, policy) -> list[Finding]:
    client = storage.Client(project=project_id, credentials=credentials)
    findings: list[Finding] = []

    findings.extend(check_missing_audit_logging(policy, project_id))

    try:
        buckets = list(client.list_buckets())
    except GoogleAPIError as exc:
        findings.append(
            unable_to_verify("GCS-00", CATEGORY, "Unable to list Cloud Storage buckets", "project", "global", error_reason(exc))
        )
        return findings

    for bucket in buckets:
        location = (bucket.location or "unknown").lower()
        findings.extend(check_public_buckets(client, bucket, location))
        findings.extend(check_uniform_bucket_level_access(bucket, location))
        findings.extend(check_retention_policy(bucket, location))

    return findings
