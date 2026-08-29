"""Credential helpers: Application Default Credentials plus optional
service-account impersonation, and small utilities shared by every check
module.

Unlike the AWS static-access-key pattern, no long-lived secret ever touches
disk here. `gcloud auth application-default login` gives the local machine
base user credentials; passing --impersonate-service-account wraps those in
short-lived, on-demand tokens minted *as* the scanner's own least-privilege
service account, so the actual API calls never run under your personal
account.
"""

import logging

import google.auth
import google.auth.exceptions
from google.api_core.exceptions import Forbidden, GoogleAPIError, PermissionDenied
from google.auth import impersonated_credentials
from google.cloud import resourcemanager_v3

logger = logging.getLogger("gcpguard")

CLOUD_PLATFORM_SCOPE = ["https://www.googleapis.com/auth/cloud-platform"]
PERMISSION_DENIED_EXCEPTIONS = (PermissionDenied, Forbidden)


def get_credentials(impersonate_service_account: str | None, project: str | None = None):
    """Return (credentials, resolved_project_id)."""
    try:
        source_creds, adc_project = google.auth.default(scopes=CLOUD_PLATFORM_SCOPE)
    except google.auth.exceptions.DefaultCredentialsError as exc:
        raise SystemExit(
            "No Application Default Credentials found. Run "
            "'gcloud auth application-default login' first."
        ) from exc

    resolved_project = project or adc_project
    if not impersonate_service_account:
        return source_creds, resolved_project

    creds = impersonated_credentials.Credentials(
        source_credentials=source_creds,
        target_principal=impersonate_service_account,
        target_scopes=CLOUD_PLATFORM_SCOPE,
        lifetime=3600,
    )
    return creds, resolved_project


def is_permission_denied(exc: Exception) -> bool:
    return isinstance(exc, PERMISSION_DENIED_EXCEPTIONS)


def error_reason(exc: Exception) -> str:
    return "permission denied" if is_permission_denied(exc) else str(exc)


def get_project_iam_policy(project_id: str, credentials):
    """Fetch the project's IAM policy once; callers reuse it for bindings
    (IAM-01/03/04, GCS-02) and audit configs (LOG-01, SM-02) instead of each
    check re-fetching the same resource."""
    client = resourcemanager_v3.ProjectsClient(credentials=credentials)
    return client.get_iam_policy(request={"resource": f"projects/{project_id}"})


def audit_log_types_enabled(policy, service: str) -> set[str]:
    """Which Data Access log types (DATA_READ/DATA_WRITE/ADMIN_READ) are
    enabled for `service` per the project's IAM audit config. Admin Activity
    (ADMIN_WRITE) logs are always-on in GCP and are not configurable here --
    only Data Access logs require opt-in."""
    enabled: set[str] = set()
    for audit_config in policy.audit_configs:
        if audit_config.service not in (service, "allServices"):
            continue
        for log_config in audit_config.audit_log_configs:
            enabled.add(log_config.log_type.name)
    return enabled


def member_domain(member: str) -> str | None:
    """Extract the email domain from an IAM member string like
    'user:alice@example.com' or 'serviceAccount:x@project.iam.gserviceaccount.com'."""
    if ":" not in member:
        return None
    _, identifier = member.split(":", 1)
    if "@" not in identifier:
        return None
    return identifier.rsplit("@", 1)[1]
