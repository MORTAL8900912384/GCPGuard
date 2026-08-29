"""Shared data model for GCPGuard findings."""

from dataclasses import asdict, dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# Higher weight = more impact on the aggregate risk score.
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    check_id: str
    category: str
    severity: Severity
    title: str
    resource_id: str
    location: str
    description: str
    remediation: str
    status: str = "FAIL"  # FAIL | UNABLE_TO_VERIFY

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


def unable_to_verify(
    check_id: str,
    category: str,
    title: str,
    resource_id: str,
    location: str,
    reason: str,
) -> Finding:
    """Standard finding emitted when a check can't run due to missing permissions
    or an unexpected API error, so one blocked check never aborts the whole scan."""
    return Finding(
        check_id=check_id,
        category=category,
        severity=Severity.INFO,
        title=title,
        resource_id=resource_id,
        location=location,
        description=f"Unable to verify this check: {reason}",
        remediation="Grant the scanner's custom IAM role the permissions required for "
        "this check (see gcp-role.yaml) and re-run the scan.",
        status="UNABLE_TO_VERIFY",
    )
