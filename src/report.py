"""Markdown / HTML report generation from the JSON findings payload, via Jinja2.

Report layout (per spec): Executive Summary -> Findings by Severity ->
Affected Resources -> Remediation Steps (inline per finding).
"""

import logging
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

logger = logging.getLogger("gcpguard")

TEMPLATE_DIR = Path(__file__).parent / "templates"
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _group_by_severity(findings: list[dict]) -> dict:
    groups: dict[str, list[dict]] = {sev: [] for sev in SEVERITY_ORDER}
    for f in findings:
        groups.setdefault(f["severity"], []).append(f)
    return {sev: items for sev, items in groups.items() if items}


def _affected_resources(findings: list[dict]) -> list[dict]:
    """One row per (category, resource_id), keeping its most severe finding."""
    rank = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
    best: dict[tuple, dict] = {}
    for f in findings:
        key = (f["category"], f["resource_id"])
        current = best.get(key)
        if current is None or rank[f["severity"]] < rank[current["severity"]]:
            best[key] = f
    return sorted(best.values(), key=lambda f: (rank[f["severity"]], f["category"], f["resource_id"]))


def build_report_context(payload: dict) -> dict:
    findings = payload["findings"]
    verified = [f for f in findings if f.get("status") != "UNABLE_TO_VERIFY"]
    unable = [f for f in findings if f.get("status") == "UNABLE_TO_VERIFY"]
    return {
        "scan_metadata": payload["scan_metadata"],
        "risk_summary": payload["risk_summary"],
        "findings_by_severity": _group_by_severity(verified),
        "affected_resources": _affected_resources(verified),
        "unable_to_verify": unable,
    }


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html",)),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def generate_markdown(payload: dict) -> str:
    return _env().get_template("report.md.j2").render(**build_report_context(payload))


def generate_html(payload: dict) -> str:
    return _env().get_template("report.html.j2").render(**build_report_context(payload))


def write_reports(payload: dict, md_path: Path, html_path: Path) -> None:
    md_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(generate_markdown(payload), encoding="utf-8")
    html_path.write_text(generate_html(payload), encoding="utf-8")
    logger.info("Wrote Markdown report to %s", md_path)
    logger.info("Wrote HTML report to %s", html_path)
