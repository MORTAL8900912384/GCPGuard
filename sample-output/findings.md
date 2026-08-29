# GCPGuard Findings Report

**Project:** example-project
**Scan time (UTC):** 2026-08-29T16:45:29.097712+00:00
**Categories scanned:** iam, secretmanager, storage, logging, compute

## Executive Summary

**Overall risk score:** 34 *(weighted: Critical=10, High=5, Medium=3, Low=1)*

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 6 |
| Medium | 1 |
| Low | 1 |

Total findings: **9**
Unable to verify (missing permissions or errors): **1**

## Findings by Severity

### HIGH (6)

#### [IAM-01] Service account holds a primitive role (roles/owner or roles/editor)

- **Category:** iam
- **Resource:** `123456789012-compute@developer.gserviceaccount.com`
- **Location:** global
- **Description:** Service account 'serviceAccount:123456789012-compute@developer.gserviceaccount.com' is bound to 'roles/editor' at the project level -- a primitive role granting broad, undifferentiated access instead of the specific permissions the workload needs.
- **Remediation:** Replace the primitive role with a least-privilege predefined or custom IAM role scoped to what this service account actually needs.

#### [GCS-02] Data Access audit logging not enabled for Cloud Storage

- **Category:** storage
- **Resource:** `project`
- **Location:** global
- **Description:** Project-wide Data Access audit logging for storage.googleapis.com is missing log type(s) DATA_READ, DATA_WRITE, so object reads/writes are not captured in Cloud Logging.
- **Remediation:** Enable DATA_READ and DATA_WRITE audit logs for storage.googleapis.com in the project's IAM audit config.

#### [LOG-01] Data Access audit logs not fully enabled for a sensitive service

- **Category:** logging
- **Resource:** `secretmanager.googleapis.com`
- **Location:** global
- **Description:** Secret Manager (secretmanager.googleapis.com) is missing Data Access log type(s) DATA_READ, DATA_WRITE in the project's audit config, so reads/writes against it are not fully captured in Cloud Logging.
- **Remediation:** Add an auditConfigs entry for this service enabling DATA_READ and DATA_WRITE in the project's IAM policy (Console: IAM > Audit Logs).

#### [LOG-01] Data Access audit logs not fully enabled for a sensitive service

- **Category:** logging
- **Resource:** `storage.googleapis.com`
- **Location:** global
- **Description:** Cloud Storage (storage.googleapis.com) is missing Data Access log type(s) DATA_READ, DATA_WRITE in the project's audit config, so reads/writes against it are not fully captured in Cloud Logging.
- **Remediation:** Add an auditConfigs entry for this service enabling DATA_READ and DATA_WRITE in the project's IAM policy (Console: IAM > Audit Logs).

#### [COMPUTE-02] Firewall rule allows a sensitive port from the entire internet

- **Category:** compute
- **Resource:** `default-allow-rdp`
- **Location:** global
- **Description:** Firewall rule 'default-allow-rdp' allows inbound access from 0.0.0.0/0 or ::/0 on sensitive port(s): RDP (3389).
- **Remediation:** Restrict the source range to specific trusted CIDRs, or require IAP/bastion access instead of exposing the port directly.

#### [COMPUTE-02] Firewall rule allows a sensitive port from the entire internet

- **Category:** compute
- **Resource:** `default-allow-ssh`
- **Location:** global
- **Description:** Firewall rule 'default-allow-ssh' allows inbound access from 0.0.0.0/0 or ::/0 on sensitive port(s): SSH (22).
- **Remediation:** Restrict the source range to specific trusted CIDRs, or require IAP/bastion access instead of exposing the port directly.

### MEDIUM (1)

#### [LOG-02] No log sink exporting to a durable, external destination

- **Category:** logging
- **Resource:** `project`
- **Location:** global
- **Description:** Only the built-in system sink(s) exist; logs stay in Cloud Logging's own retention window with no export to BigQuery, Cloud Storage, or Pub/Sub for longer-term retention or downstream security monitoring.
- **Remediation:** Create a log sink exporting at least security-relevant logs (Data Access logs, audit logs) to a BigQuery dataset or a locked/retention-configured Cloud Storage bucket.

### LOW (1)

#### [LOG-03] Log bucket retention period is short

- **Category:** logging
- **Resource:** `projects/example-project/locations/global/buckets/_Default`
- **Location:** global
- **Description:** Log bucket '_Default' retains logs for only 30 days (recommended: >= 400), limiting how far back incident investigations and staleness checks (e.g. SM-02) can look.
- **Remediation:** Increase the bucket's retention period to at least 400 days if cost allows, or export to BigQuery/GCS for longer retention.

## Affected Resources

| Severity | Category | Check | Resource | Location |
|---|---|---|---|---|
| HIGH | compute | COMPUTE-02 | `default-allow-rdp` | global |
| HIGH | compute | COMPUTE-02 | `default-allow-ssh` | global |
| HIGH | iam | IAM-01 | `123456789012-compute@developer.gserviceaccount.com` | global |
| HIGH | logging | LOG-01 | `secretmanager.googleapis.com` | global |
| HIGH | logging | LOG-01 | `storage.googleapis.com` | global |
| HIGH | storage | GCS-02 | `project` | global |
| MEDIUM | logging | LOG-02 | `project` | global |
| LOW | logging | LOG-03 | `projects/example-project/locations/global/buckets/_Default` | global |

## Unable to Verify

These checks could not be completed, typically due to missing permissions on the
scanner's own service account, or (for SM-02) audit logging not yet being enabled.
Grant the missing permissions (see `gcp-role.yaml`) and re-run the scan for full
coverage.

| Check | Category | Resource | Location | Reason |
|---|---|---|---|---|
| SM-02 | secretmanager | `project` | global | Secret Manager Data Access (read) audit logs are not enabled (see LOG-01), so access history isn't available to determine staleness. |
