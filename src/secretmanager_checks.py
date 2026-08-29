"""Secret Manager checks (3 checks).

check_stale_secrets (SM-02) depends on Secret Manager Data Access audit logs
already being enabled (LOG-01) -- if they aren't, "no access logged" would
mean "never used" and "never audited" indistinguishably, so the check
degrades to UNABLE_TO_VERIFY instead of guessing.
"""

import logging
from datetime import datetime, timedelta, timezone

from google.api_core.exceptions import GoogleAPIError
from google.cloud import secretmanager_v1
from google.cloud.logging_v2.services.logging_service_v2 import LoggingServiceV2Client

from gcp_session import audit_log_types_enabled, error_reason
from models import Finding, Severity, unable_to_verify

logger = logging.getLogger("gcpguard")

CATEGORY = "secretmanager"
STALE_AFTER_DAYS = 90
ACCESS_METHOD = "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
PER_SECRET_ACCESSOR_ROLES = {
    "roles/secretmanager.secretAccessor",
    "roles/secretmanager.admin",
    "roles/secretmanager.secretVersionManager",
}


# --- Check SM-01: secrets with no expiry configured -------------------------


def check_secrets_without_expiry(secretmanager_client, project_id: str) -> list[Finding]:
    check_id = "SM-01"
    title = "Secret has no expiry configured"
    findings: list[Finding] = []

    try:
        secrets = list(secretmanager_client.list_secrets(request={"parent": f"projects/{project_id}"}))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    for secret in secrets:
        has_expiry = "expire_time" in secret or "ttl" in secret
        if not has_expiry:
            secret_id = secret.name.rsplit("/", 1)[-1]
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.LOW,
                    title=title,
                    resource_id=secret.name,
                    location="global",
                    description=f"Secret '{secret_id}' has no expire_time or ttl set, so it "
                    "will never be automatically cleaned up even if abandoned.",
                    remediation="Set an expiry (gcloud secrets update --expire-time / --ttl) "
                    "if the secret has a known lifecycle, or document why it must persist "
                    "indefinitely.",
                )
            )
    return findings


# --- Check SM-02: secrets not accessed in 90+ days --------------------------


def check_stale_secrets(secretmanager_client, logging_client, project_id: str, policy) -> list[Finding]:
    check_id = "SM-02"
    title = f"Secret not accessed in {STALE_AFTER_DAYS}+ days"

    missing_log_types = {"DATA_READ"} - audit_log_types_enabled(policy, "secretmanager.googleapis.com")
    if missing_log_types:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.INFO,
                title=title,
                resource_id="project",
                location="global",
                description="Secret Manager Data Access (read) audit logs are not enabled "
                "(see LOG-01), so access history isn't available to determine staleness.",
                remediation="Enable Data Access audit logs for Secret Manager, then re-run "
                "this check after enough history accumulates.",
                status="UNABLE_TO_VERIFY",
            )
        ]

    try:
        secrets = list(secretmanager_client.list_secrets(request={"parent": f"projects/{project_id}"}))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    findings: list[Finding] = []
    now = datetime.now(timezone.utc)

    for secret in secrets:
        secret_id = secret.name.rsplit("/", 1)[-1]
        log_filter = (
            f'protoPayload.methodName="{ACCESS_METHOD}" AND '
            f'protoPayload.resourceName:"{secret.name}"'
        )
        try:
            entries = logging_client.list_log_entries(
                request={
                    "resource_names": [f"projects/{project_id}"],
                    "filter": log_filter,
                    "order_by": "timestamp desc",
                    "page_size": 1,
                }
            )
            last_entry = next(iter(entries), None)
        except GoogleAPIError as exc:
            findings.append(unable_to_verify(check_id, CATEGORY, title, secret.name, "global", error_reason(exc)))
            continue

        if last_entry is None:
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.LOW,
                    title=title,
                    resource_id=secret.name,
                    location="global",
                    description=f"Secret '{secret_id}' has no recorded AccessSecretVersion "
                    "calls in the available Cloud Logging history.",
                    remediation="Confirm the secret is still needed; delete it if it's "
                    "abandoned, or note why it's held in reserve.",
                )
            )
            continue

        age_days = (now - last_entry.timestamp).days
        if age_days > STALE_AFTER_DAYS:
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.LOW,
                    title=title,
                    resource_id=secret.name,
                    location="global",
                    description=f"Secret '{secret_id}' was last accessed {age_days} days ago.",
                    remediation="Confirm the secret is still needed; delete it if it's "
                    "abandoned, or note why it's held in reserve.",
                )
            )
    return findings


# --- Check SM-03: secret accessible by more than one service account -------


def check_over_shared_secrets(secretmanager_client, project_id: str) -> list[Finding]:
    check_id = "SM-03"
    title = "Secret is accessible by more than one service account"
    findings: list[Finding] = []

    try:
        secrets = list(secretmanager_client.list_secrets(request={"parent": f"projects/{project_id}"}))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    for secret in secrets:
        try:
            secret_policy = secretmanager_client.get_iam_policy(request={"resource": secret.name})
        except GoogleAPIError as exc:
            findings.append(unable_to_verify(check_id, CATEGORY, title, secret.name, "global", error_reason(exc)))
            continue

        accessors: set[str] = set()
        for binding in secret_policy.bindings:
            if binding.role not in PER_SECRET_ACCESSOR_ROLES:
                continue
            for member in binding.members:
                if member.startswith("serviceAccount:"):
                    accessors.add(member)

        if len(accessors) > 1:
            secret_id = secret.name.rsplit("/", 1)[-1]
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.MEDIUM,
                    title=title,
                    resource_id=secret.name,
                    location="global",
                    description=f"Secret '{secret_id}' is accessible by {len(accessors)} "
                    f"service accounts: {', '.join(sorted(a.removeprefix('serviceAccount:') for a in accessors))}.",
                    remediation="Confirm every listed service account genuinely needs this "
                    "secret. Split the secret per-consumer if the sharing isn't intentional.",
                )
            )
    return findings


# --- Orchestration -----------------------------------------------------------


def run_secretmanager_checks(project_id: str, credentials, policy) -> list[Finding]:
    secretmanager_client = secretmanager_v1.SecretManagerServiceClient(credentials=credentials)
    logging_client = LoggingServiceV2Client(credentials=credentials)

    findings: list[Finding] = []
    findings.extend(check_secrets_without_expiry(secretmanager_client, project_id))
    findings.extend(check_stale_secrets(secretmanager_client, logging_client, project_id, policy))
    findings.extend(check_over_shared_secrets(secretmanager_client, project_id))
    return findings
