"""GCPGuard orchestrator / CLI entrypoint.

Ported from CloudGuard (AWS): same architecture -- per-category check
modules returning Finding lists, graceful degradation to UNABLE_TO_VERIFY,
scored JSON output, Markdown/HTML reports, Streamlit dashboard -- retargeted
at GCP's IAM, Secret Manager, Cloud Storage, Cloud Logging, and Compute APIs.
"""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from compute_checks import run_compute_checks
from gcp_session import error_reason, get_credentials, get_project_iam_policy
from google.api_core.exceptions import GoogleAPIError
from google.cloud import resourcemanager_v3
from iam_checks import run_iam_checks
from logging_checks import run_logging_checks
from models import SEVERITY_WEIGHT, Finding, Severity
from report import write_reports
from secretmanager_checks import run_secretmanager_checks
from storage_checks import run_storage_checks

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("gcpguard")

ALL_CATEGORIES = ["iam", "secretmanager", "storage", "logging", "compute"]


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="GCPGuard - lightweight GCP misconfiguration scanner (CSPM)."
    )
    parser.add_argument("--project", required=True, help="GCP project ID to scan.")
    parser.add_argument(
        "--impersonate-service-account",
        default=None,
        help="Service account email to impersonate for all API calls (e.g. "
        "gcpguard-scanner@<project>.iam.gserviceaccount.com). Omit to run as your "
        "own ADC identity, mainly useful for local debugging.",
    )
    parser.add_argument(
        "--categories",
        nargs="+",
        default=ALL_CATEGORIES,
        choices=ALL_CATEGORIES,
        help="Which check categories to run. Default: all five categories.",
    )
    parser.add_argument(
        "--allowed-domains",
        default=None,
        help="Comma-separated list of trusted email domains for IAM-03 (external "
        "member detection). Required for that check to run in a project with no "
        "Cloud Organization.",
    )
    parser.add_argument(
        "--output",
        default="output/findings.json",
        help="Path to write the JSON findings report. Markdown/HTML reports are "
        "written alongside it with the same name unless --no-report is passed. "
        "Default: output/findings.json",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip generating the Markdown/HTML reports; write only the JSON findings.",
    )
    return parser.parse_args(argv)


def safe_run_category(name: str, func, findings: list[Finding], *args, **kwargs) -> None:
    """Run an entire check category defensively: if something unexpected blows
    up the whole category, log it and record one INFO finding instead of
    crashing the scan."""
    try:
        findings.extend(func(*args, **kwargs))
    except Exception as exc:  # noqa: BLE001 - intentionally broad: never crash the scan
        logger.error("Category '%s' failed unexpectedly: %s", name, exc, exc_info=True)
        findings.append(
            Finding(
                check_id=f"{name.upper()}-000",
                category=name,
                severity=Severity.INFO,
                title=f"{name.upper()} checks could not be completed",
                resource_id="N/A",
                location="N/A",
                description=f"Unexpected error while running {name} checks: {exc}",
                remediation="Check scanner logs, confirm the service account's IAM "
                "permissions, and re-run the scan.",
                status="UNABLE_TO_VERIFY",
            )
        )


def score_findings(findings: list[Finding]) -> dict:
    counts = {sev.value: 0 for sev in Severity}
    weighted_total = 0
    for f in findings:
        if f.status == "UNABLE_TO_VERIFY":
            continue
        counts[f.severity.value] += 1
        weighted_total += SEVERITY_WEIGHT[f.severity]
    return {
        "counts_by_severity": counts,
        "risk_score": weighted_total,
        "unable_to_verify_count": sum(1 for f in findings if f.status == "UNABLE_TO_VERIFY"),
    }


def build_payload(findings: list[Finding], args: argparse.Namespace, project_id: str) -> dict:
    return {
        "scan_metadata": {
            "project_id": project_id,
            "scan_time_utc": datetime.now(timezone.utc).isoformat(),
            "categories_scanned": args.categories,
            "total_findings": len(findings),
        },
        "risk_summary": score_findings(findings),
        "findings": [f.to_dict() for f in findings],
    }


def write_output(payload: dict, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)
    logger.info("Wrote %d findings to %s", payload["scan_metadata"]["total_findings"], out_path)


def main(argv=None) -> int:
    args = parse_args(argv)
    allowed_domains = (
        {d.strip() for d in args.allowed_domains.split(",") if d.strip()}
        if args.allowed_domains
        else None
    )

    credentials, resolved_project = get_credentials(args.impersonate_service_account, args.project)
    project_id = args.project or resolved_project
    if not project_id:
        logger.error("No project ID resolved. Pass --project explicitly.")
        return 1

    try:
        rm_client = resourcemanager_v3.ProjectsClient(credentials=credentials)
        project = rm_client.get_project(name=f"projects/{project_id}")
    except GoogleAPIError as exc:
        logger.error("Failed to authenticate against project '%s': %s", project_id, error_reason(exc))
        return 1

    identity = args.impersonate_service_account or "your ADC user identity"
    logger.info("Authenticated as %s (project %s)", identity, project.project_id)
    logger.info("Running categories: %s", ", ".join(args.categories))

    findings: list[Finding] = []

    try:
        policy = get_project_iam_policy(project_id, credentials)
    except GoogleAPIError as exc:
        logger.error("Could not fetch project IAM policy: %s", error_reason(exc))
        return 1

    if "iam" in args.categories:
        logger.info("Running IAM checks...")
        safe_run_category("iam", run_iam_checks, findings, project_id, credentials, policy, allowed_domains)

    if "secretmanager" in args.categories:
        logger.info("Running Secret Manager checks...")
        safe_run_category("secretmanager", run_secretmanager_checks, findings, project_id, credentials, policy)

    if "storage" in args.categories:
        logger.info("Running Cloud Storage checks...")
        safe_run_category("storage", run_storage_checks, findings, project_id, credentials, policy)

    if "logging" in args.categories:
        logger.info("Running Cloud Logging checks...")
        safe_run_category("logging", run_logging_checks, findings, project_id, credentials, policy)

    if "compute" in args.categories:
        logger.info("Running Compute checks...")
        safe_run_category("compute", run_compute_checks, findings, project_id, credentials)

    out_path = Path(args.output)
    payload = build_payload(findings, args, project_id)
    write_output(payload, out_path)

    if not args.no_report:
        write_reports(payload, out_path.with_suffix(".md"), out_path.with_suffix(".html"))

    summary = score_findings(findings)
    logger.info(
        "Scan complete. Risk score: %d | Critical: %d High: %d Medium: %d Low: %d | Unable to verify: %d",
        summary["risk_score"],
        summary["counts_by_severity"]["CRITICAL"],
        summary["counts_by_severity"]["HIGH"],
        summary["counts_by_severity"]["MEDIUM"],
        summary["counts_by_severity"]["LOW"],
        summary["unable_to_verify_count"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
