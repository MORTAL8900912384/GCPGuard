"""IAM misconfiguration checks (4 checks).

check_wildcard_project_roles (IAM-01) and check_secret_access_all_secrets
(IAM-04) reuse the project IAM policy fetched once in scanner.py; the others
call the IAM Admin API / Secret Manager API directly.
"""

import logging
from datetime import datetime, timezone

from google.api_core.exceptions import GoogleAPIError
from google.cloud import iam_admin_v1, secretmanager_v1

from gcp_session import error_reason, member_domain
from models import Finding, Severity, unable_to_verify

logger = logging.getLogger("gcpguard")

CATEGORY = "iam"
SA_KEY_MAX_AGE_DAYS = 90
PRIMITIVE_OVERPRIVILEGED_ROLES = {"roles/owner", "roles/editor"}
SECRET_PROJECT_LEVEL_ROLES = {"roles/secretmanager.secretAccessor", "roles/secretmanager.admin"}
SECRET_PER_SECRET_ACCESSOR_ROLES = {
    "roles/secretmanager.secretAccessor",
    "roles/secretmanager.admin",
    "roles/secretmanager.secretVersionManager",
}


# --- Check IAM-01: service accounts with roles/owner or roles/editor -------


def check_primitive_role_service_accounts(policy, project_id: str) -> list[Finding]:
    check_id = "IAM-01"
    title = "Service account holds a primitive role (roles/owner or roles/editor)"
    findings: list[Finding] = []

    for binding in policy.bindings:
        if binding.role not in PRIMITIVE_OVERPRIVILEGED_ROLES:
            continue
        for member in binding.members:
            if not member.startswith("serviceAccount:"):
                continue
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.HIGH,
                    title=title,
                    resource_id=member.removeprefix("serviceAccount:"),
                    location="global",
                    description=f"Service account '{member}' is bound to '{binding.role}' at "
                    f"the project level -- a primitive role granting broad, undifferentiated "
                    "access instead of the specific permissions the workload needs.",
                    remediation="Replace the primitive role with a least-privilege predefined "
                    "or custom IAM role scoped to what this service account actually needs.",
                )
            )
    return findings


# --- Check IAM-02: service account keys older than 90 days -----------------


def check_stale_service_account_keys(iam_client, project_id: str) -> list[Finding]:
    check_id = "IAM-02"
    title = f"Service account key older than {SA_KEY_MAX_AGE_DAYS} days"
    findings: list[Finding] = []
    now = datetime.now(timezone.utc)

    try:
        accounts = list(iam_client.list_service_accounts(request={"name": f"projects/{project_id}"}))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    for sa in accounts:
        try:
            keys = iam_client.list_service_account_keys(
                request={"name": sa.name, "key_types": [iam_admin_v1.ListServiceAccountKeysRequest.KeyType.USER_MANAGED]}
            ).keys
        except GoogleAPIError as exc:
            findings.append(unable_to_verify(check_id, CATEGORY, title, sa.email, "global", error_reason(exc)))
            continue

        for key in keys:
            age_days = (now - key.valid_after_time).days
            if age_days > SA_KEY_MAX_AGE_DAYS:
                key_id = key.name.rsplit("/", 1)[-1]
                findings.append(
                    Finding(
                        check_id=check_id,
                        category=CATEGORY,
                        severity=Severity.LOW,
                        title=title,
                        resource_id=f"{sa.email}/{key_id}",
                        location="global",
                        description=f"User-managed key {key_id} for service account "
                        f"'{sa.email}' is {age_days} days old.",
                        remediation="Rotate the key (create a new one, update usages, then "
                        "delete the old key), or switch the workload to Workload Identity / "
                        "impersonation so no long-lived key is needed at all.",
                    )
                )
    return findings


# --- Check IAM-03: external (non-allowlisted-domain) project members -------


def check_external_members(policy, allowed_domains: set[str] | None) -> list[Finding]:
    check_id = "IAM-03"
    title = "Project IAM binding grants access to a non-organization member"

    if not allowed_domains:
        return [
            Finding(
                check_id=check_id,
                category=CATEGORY,
                severity=Severity.INFO,
                title=title,
                resource_id="project",
                location="global",
                description="No --allowed-domains was provided, and this project has no Cloud "
                "Organization to derive a trusted domain from, so external members cannot be "
                "distinguished from expected ones.",
                remediation="Re-run with --allowed-domains yourdomain.com[,otherdomain.com] "
                "to enable this check.",
                status="UNABLE_TO_VERIFY",
            )
        ]

    findings: list[Finding] = []
    for binding in policy.bindings:
        for member in binding.members:
            if not (member.startswith("user:") or member.startswith("group:")):
                continue
            domain = member_domain(member)
            if domain and domain not in allowed_domains:
                findings.append(
                    Finding(
                        check_id=check_id,
                        category=CATEGORY,
                        severity=Severity.MEDIUM,
                        title=title,
                        resource_id=member,
                        location="global",
                        description=f"'{member}' is bound to role '{binding.role}' at the "
                        f"project level but its domain ('{domain}') is not in the allowed "
                        f"list ({', '.join(sorted(allowed_domains))}).",
                        remediation="Verify this member should have project access. Remove "
                        "the binding if it's unexpected, or add the domain to the allowlist "
                        "if it's a trusted external collaborator.",
                    )
                )
    return findings


# --- Check IAM-04: service account can access every secret -----------------


def check_secret_access_all_secrets(
    policy, secretmanager_client, project_id: str
) -> list[Finding]:
    check_id = "IAM-04"
    title = "Service account has access to every secret in the project"
    findings: list[Finding] = []
    flagged: set[str] = set()

    for binding in policy.bindings:
        if binding.role not in SECRET_PROJECT_LEVEL_ROLES:
            continue
        for member in binding.members:
            if not member.startswith("serviceAccount:"):
                continue
            if member in flagged:
                continue
            flagged.add(member)
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.HIGH,
                    title=title,
                    resource_id=member.removeprefix("serviceAccount:"),
                    location="global",
                    description=f"Service account '{member}' holds '{binding.role}' at the "
                    "project level, which grants secretmanager.versions.access on every "
                    "secret in the project rather than the specific ones it needs.",
                    remediation="Replace the project-level grant with per-secret "
                    "roles/secretmanager.secretAccessor bindings scoped to only the secrets "
                    "this service account actually consumes.",
                )
            )

    try:
        secrets = list(secretmanager_client.list_secrets(request={"parent": f"projects/{project_id}"}))
    except GoogleAPIError as exc:
        findings.append(unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc)))
        return findings

    if len(secrets) < 2:
        return findings

    access_counts: dict[str, int] = {}
    for secret in secrets:
        try:
            secret_policy = secretmanager_client.get_iam_policy(request={"resource": secret.name})
        except GoogleAPIError as exc:
            findings.append(unable_to_verify(check_id, CATEGORY, title, secret.name, "global", error_reason(exc)))
            continue
        seen_this_secret: set[str] = set()
        for binding in secret_policy.bindings:
            if binding.role not in SECRET_PER_SECRET_ACCESSOR_ROLES:
                continue
            for member in binding.members:
                if member.startswith("serviceAccount:") and member not in seen_this_secret:
                    seen_this_secret.add(member)
                    access_counts[member] = access_counts.get(member, 0) + 1

    for member, count in access_counts.items():
        if count == len(secrets) and member not in flagged:
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.HIGH,
                    title=title,
                    resource_id=member.removeprefix("serviceAccount:"),
                    location="global",
                    description=f"Service account '{member}' has an accessor role on all "
                    f"{count} secrets in the project via individual per-secret grants.",
                    remediation="Confirm this service account genuinely needs every secret. "
                    "If not, remove the grants for the secrets it doesn't use.",
                )
            )
    return findings


# --- Orchestration -----------------------------------------------------------


def run_iam_checks(project_id: str, credentials, policy, allowed_domains: set[str] | None) -> list[Finding]:
    iam_client = iam_admin_v1.IAMClient(credentials=credentials)
    secretmanager_client = secretmanager_v1.SecretManagerServiceClient(credentials=credentials)

    findings: list[Finding] = []
    findings.extend(check_primitive_role_service_accounts(policy, project_id))
    findings.extend(check_stale_service_account_keys(iam_client, project_id))
    findings.extend(check_external_members(policy, allowed_domains))
    findings.extend(check_secret_access_all_secrets(policy, secretmanager_client, project_id))
    return findings
