"""Compute checks (2 checks, stretch goal)."""

import logging

from google.api_core.exceptions import GoogleAPIError
from google.cloud import compute_v1

from gcp_session import error_reason
from models import Finding, Severity, unable_to_verify

logger = logging.getLogger("gcpguard")

CATEGORY = "compute"

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP"}
WORLD_CIDRS = {"0.0.0.0/0", "::/0"}
DEFAULT_COMPUTE_SA_SUFFIX = "-compute@developer.gserviceaccount.com"


def _port_in_range(port_spec: str, port: int) -> bool:
    if "-" in port_spec:
        low, high = port_spec.split("-", 1)
        return int(low) <= port <= int(high)
    return int(port_spec) == port


def _rule_covers_port(allowed, port: int) -> bool:
    if allowed.I_p_protocol in ("all", "-1"):
        return True
    if allowed.I_p_protocol not in ("tcp", "udp"):
        return False
    if not allowed.ports:  # empty list = every port for this protocol
        return True
    return any(_port_in_range(spec, port) for spec in allowed.ports)


# --- Check COMPUTE-01: VM instances using the default compute SA -----------


def check_default_service_account_instances(instances_client: compute_v1.InstancesClient, project_id: str) -> list[Finding]:
    check_id = "COMPUTE-01"
    title = "VM instance uses the default Compute Engine service account"
    findings: list[Finding] = []

    try:
        agg = instances_client.aggregated_list(request={"project": project_id})
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    for zone, scoped_list in agg:
        for instance in scoped_list.instances or []:
            for sa in instance.service_accounts:
                if sa.email.endswith(DEFAULT_COMPUTE_SA_SUFFIX):
                    findings.append(
                        Finding(
                            check_id=check_id,
                            category=CATEGORY,
                            severity=Severity.MEDIUM,
                            title=title,
                            resource_id=instance.name,
                            location=zone.rsplit("/", 1)[-1],
                            description=f"Instance '{instance.name}' runs as the default "
                            f"Compute Engine service account ('{sa.email}'), which historically "
                            "holds project Editor and is shared across every VM that doesn't "
                            "specify its own.",
                            remediation="Attach a dedicated, least-privilege service account "
                            "to this instance instead of the default one.",
                        )
                    )
                    break
    return findings


# --- Check COMPUTE-02: firewall rules open to the world on SSH/RDP ---------


def check_open_sensitive_ports(firewalls_client: compute_v1.FirewallsClient, project_id: str) -> list[Finding]:
    check_id = "COMPUTE-02"
    title = "Firewall rule allows a sensitive port from the entire internet"
    findings: list[Finding] = []

    try:
        rules = list(firewalls_client.list(project=project_id))
    except GoogleAPIError as exc:
        return [unable_to_verify(check_id, CATEGORY, title, "project", "global", error_reason(exc))]

    for rule in rules:
        if rule.disabled or rule.direction != "INGRESS":
            continue
        if not (set(rule.source_ranges) & WORLD_CIDRS):
            continue

        exposed_ports: dict[int, str] = {}
        for allowed in rule.allowed:
            for port, name in SENSITIVE_PORTS.items():
                if _rule_covers_port(allowed, port):
                    exposed_ports[port] = name

        if exposed_ports:
            port_list = ", ".join(f"{name} ({port})" for port, name in sorted(exposed_ports.items()))
            findings.append(
                Finding(
                    check_id=check_id,
                    category=CATEGORY,
                    severity=Severity.HIGH,
                    title=title,
                    resource_id=rule.name,
                    location="global",
                    description=f"Firewall rule '{rule.name}' allows inbound access from "
                    f"0.0.0.0/0 or ::/0 on sensitive port(s): {port_list}.",
                    remediation="Restrict the source range to specific trusted CIDRs, or "
                    "require IAP/bastion access instead of exposing the port directly.",
                )
            )
    return findings


# --- Orchestration -----------------------------------------------------------


def run_compute_checks(project_id: str, credentials) -> list[Finding]:
    instances_client = compute_v1.InstancesClient(credentials=credentials)
    firewalls_client = compute_v1.FirewallsClient(credentials=credentials)

    findings: list[Finding] = []
    findings.extend(check_default_service_account_instances(instances_client, project_id))
    findings.extend(check_open_sensitive_ports(firewalls_client, project_id))
    return findings
