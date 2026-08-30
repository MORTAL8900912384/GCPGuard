# GCPGuard — GCP Misconfiguration Scanner (Mini-CSPM)

A lightweight, read-only GCP security posture scanner built with the `google-cloud-*`
Python SDKs. It scans a GCP project across five categories (IAM, Secret Manager, Cloud
Storage, Cloud Logging, Compute) for common misconfigurations and produces a scored,
prioritized findings report.

**Status:** infrastructure provisioned (dedicated project, custom least-privilege role,
scanner service account, impersonation wired up) and all 16 checks implemented (4 IAM,
3 Secret Manager, 4 Cloud Storage, 3 Cloud Logging, 2 Compute), validated end-to-end
against a live project. A redacted sample report (JSON/Markdown/HTML) from that run is
in [`sample-output/`](sample-output/) — project number and IDs are replaced with
placeholders, but the findings themselves are real output from the scanner, not
fabricated. `output/` ships empty; run the scanner against your own project to
regenerate it. See [Limitations](#limitations) for what's intentionally out of scope
for v1.

This is a direct architectural port of CloudGuard (a sibling AWS misconfiguration
scanner, same author, not published in this repo) retargeted at GCP's APIs — same
Finding model, same graceful-
degradation pattern, same JSON/Markdown/HTML/Streamlit reporting, different cloud.

## Scope & authorization statement

**Run this tool only against a GCP project you own or are explicitly authorized to
assess.** GCPGuard is strictly read-only (only `list`/`get`/`getIamPolicy` API calls —
it never creates, modifies, or deletes any GCP resource), but scanning a project
without authorization is still a violation of Google Cloud's Acceptable Use Policy and
likely local law. This project was built and tested against the author's own personal
GCP sandbox project.

## Setup

### 1. Create a dedicated project, least-privilege role, and scanner service account

Don't run this with your personal/admin Google account credentials. Create a dedicated
project and IAM identity scoped to exactly the API calls GCPGuard needs — see
[`gcp-role.yaml`](gcp-role.yaml).

```bash
# One-time: authenticate the CLI with your own Google account (browser login).
gcloud auth login

# Create a dedicated project and link it to a billing account.
gcloud projects create gcpguard-scanner --name="GCPGuard Scanner"
gcloud config set project gcpguard-scanner
gcloud billing projects link gcpguard-scanner --billing-account=YOUR_BILLING_ACCOUNT_ID

# Enable the APIs the scanner's checks call.
gcloud services enable cloudresourcemanager.googleapis.com iam.googleapis.com \
    secretmanager.googleapis.com storage.googleapis.com logging.googleapis.com \
    compute.googleapis.com --project=gcpguard-scanner

# Create the custom least-privilege role from gcp-role.yaml.
gcloud iam roles create gcpguardScanner --project=gcpguard-scanner --file=gcp-role.yaml

# Create the scanner's own service account and bind the role to it.
gcloud iam service-accounts create gcpguard-scanner --display-name="GCPGuard Scanner"
gcloud projects add-iam-policy-binding gcpguard-scanner \
    --member="serviceAccount:gcpguard-scanner@gcpguard-scanner.iam.gserviceaccount.com" \
    --role="projects/gcpguard-scanner/roles/gcpguardScanner" --condition=None

# Let your user impersonate the scanner SA (no static key is ever created).
gcloud iam service-accounts add-iam-policy-binding \
    gcpguard-scanner@gcpguard-scanner.iam.gserviceaccount.com \
    --member="user:YOUR_EMAIL@example.com" \
    --role="roles/iam.serviceAccountTokenCreator" --project=gcpguard-scanner
```

### 2. Set up Application Default Credentials

```bash
gcloud auth application-default login
```

This gives your local machine base credentials tied to your own Google account. The
scanner then uses `google.auth.impersonated_credentials` at runtime to mint short-lived
tokens *as* the `gcpguard-scanner` service account for every API call — your personal
account never touches the scanned resources directly, and no downloaded JSON key ever
sits on disk.

### 3. Install dependencies

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
```

### 4. Run the scanner

```bash
python src/scanner.py --project gcpguard-scanner \
    --impersonate-service-account gcpguard-scanner@gcpguard-scanner.iam.gserviceaccount.com
```

Options:

| Flag | Default | Description |
|---|---|---|
| `--project` | *(required)* | GCP project ID to scan |
| `--impersonate-service-account` | none (runs as your own ADC identity) | Service account email to impersonate for every API call |
| `--categories` | all five (`iam secretmanager storage logging compute`) | Which categories to run |
| `--allowed-domains` | none | Comma-separated trusted email domains, required for IAM-03 (external member detection) in a project with no Cloud Organization |
| `--output` | `output/findings.json` | Path to write the JSON findings report |
| `--no-report` | off | Skip generating the Markdown/HTML reports; write only the JSON |

Each run writes three files next to `--output` (same name, different extension):

- `output/findings.json` — structured findings, one entry per check ID/resource pair,
  plus an overall `risk_score` (severity-weighted sum: Critical=10, High=5, Medium=3,
  Low=1) and counts by severity
- `output/findings.md` — Markdown report: Executive Summary → Findings by Severity →
  Affected Resources → Remediation Steps (inline per finding)
- `output/findings.html` — same content as a self-contained, dark-themed HTML page

### 5. (Optional) Explore results in the Streamlit dashboard

```bash
streamlit run src/dashboard.py
```

Opens a browser tab with the risk-score summary, a filterable table (by category,
severity, status, and free-text search), and a detail view for any selected finding.

The sample project was freshly provisioned with no VMs, buckets, or secrets in it, so
the sample report only surfaces IAM/logging/firewall findings — the Secret Manager and
Storage checks correctly found nothing to flag, since there was nothing there yet. Run
it against a project with real resources for a fuller picture.

## Checks

| ID | Category | Check |
|---|---|---|
| IAM-01 | IAM | Service account holds `roles/owner` or `roles/editor` (primitive role) |
| IAM-02 | IAM | Service account key older than 90 days |
| IAM-03 | IAM | Project IAM binding grants access to a non-allowlisted-domain member |
| IAM-04 | IAM | Service account can access every secret (project-level grant or full per-secret coverage) |
| SM-01 | Secret Manager | Secret has no expiry (`expireTime`/`ttl`) configured |
| SM-02 | Secret Manager | Secret not accessed in 90+ days (requires Data Access audit logs) |
| SM-03 | Secret Manager | Secret accessible by more than one service account |
| GCS-01 | Cloud Storage | Bucket IAM grants `allUsers`/`allAuthenticatedUsers` |
| GCS-02 | Cloud Storage | Data Access audit logging not enabled for Cloud Storage |
| GCS-03 | Cloud Storage | Uniform bucket-level access disabled |
| GCS-04 | Cloud Storage | No retention policy set |
| LOG-01 | Cloud Logging | Data Access audit logs not fully enabled for Secret Manager or Cloud Storage |
| LOG-02 | Cloud Logging | No log sink exporting to a durable, external destination |
| LOG-03 | Cloud Logging | Log bucket retention period below the recommended minimum |
| COMPUTE-01 | Compute | VM instance uses the default Compute Engine service account |
| COMPUTE-02 | Compute | Firewall rule allows SSH/RDP from `0.0.0.0/0` or `::/0` |

## Design notes

- **Graceful degradation**: every check is wrapped so a missing permission produces
  an `UNABLE_TO_VERIFY` finding (logged, not fatal) instead of crashing the scan. A
  whole category failing unexpectedly is likewise caught and reported as one finding
  rather than aborting the run.
- **No static credentials**: unlike CloudGuard's AWS access-key profile, GCPGuard never
  reads a downloaded key file. It impersonates its own service account via
  `google.auth.impersonated_credentials`, minting short-lived tokens on demand.
- **One IAM policy fetch, reused everywhere**: the project's IAM policy (bindings +
  audit configs) is fetched once in `scanner.py` and passed into every check that needs
  it (IAM-01/03/04, GCS-02, LOG-01, SM-02), instead of each check re-fetching the same
  resource.
- **Admin Activity logs are always-on in GCP** and cannot be disabled or configured —
  there is no GCP equivalent of an AWS-style "activity logging disabled" check. LOG-03
  checks log-bucket retention instead, the setting that's actually configurable and
  actually matters for investigation depth.

## Limitations

- Rule-based, not exhaustive — mirrors a subset of what tools like Prowler (which also
  covers GCP) or ScoutSuite check, not a replacement for them.
- v1 does not cover every GCP service: no BigQuery, Cloud KMS, VPC Service Controls,
  Security Command Center, GKE workload-level, or Cloud Functions checks.
- `output/` ships empty in this repo; run the scanner against your own sandbox project
  to generate a real sample JSON/Markdown/HTML report.
- **IAM-03** (external member detection) needs either a Cloud Organization to derive a
  trusted domain from, or an explicit `--allowed-domains` argument — most personal
  free-tier projects have no Organization, so this degrades to `UNABLE_TO_VERIFY`
  unless you pass the flag.
- **SM-02** (stale secrets) depends on Secret Manager Data Access audit logs already
  being enabled (see LOG-01) and on how far back the log bucket's retention reaches —
  it cannot distinguish "never used" from "never logged" if audit logging was only
  recently turned on.
- **GCS-02** and **LOG-01** report the same underlying audit-log gap from two angles
  (Storage-specific vs. general) rather than being fully independent checks — both are
  driven by the same project audit config.
- **IAM-04**'s per-secret aggregation pass (as opposed to the project-level grant check)
  only fires when there are 2+ secrets in the project, to avoid flagging a trivial
  single-secret match as "access to everything."
- Severity ratings are a fixed rule-based mapping (see `src/models.py`), not a
  contextual risk assessment of your specific environment.

## Project layout

```
src/
  gcp_session.py         # ADC + impersonation credentials, IAM policy/audit-config helpers
  models.py               # Finding dataclass, Severity enum, severity weighting
  iam_checks.py            # 4 IAM checks
  secretmanager_checks.py  # 3 Secret Manager checks
  storage_checks.py        # 4 Cloud Storage checks
  logging_checks.py        # 3 Cloud Logging checks
  compute_checks.py        # 2 Compute checks (stretch)
  report.py                # Jinja2-based Markdown/HTML report generation
  templates/               # report.md.j2, report.html.j2
  dashboard.py              # Streamlit dashboard (stretch goal)
  scanner.py                 # CLI entrypoint / orchestrator
gcp-role.yaml             # least-privilege custom role for the scanner's own identity
output/                   # scan output (JSON + Markdown + HTML), empty until you scan
```
