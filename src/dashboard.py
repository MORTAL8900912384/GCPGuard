"""Streamlit dashboard (stretch goal): filterable table over a GCPGuard
findings JSON report. Run with: streamlit run src/dashboard.py
"""

import json
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="GCPGuard Findings", layout="wide")

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_COLORS = {
    "CRITICAL": "#e0304a",
    "HIGH": "#f0703a",
    "MEDIUM": "#e8b430",
    "LOW": "#4a90d9",
    "INFO": "#6b7280",
}


@st.cache_data
def load_payload(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main() -> None:
    st.title("GCPGuard Findings Dashboard")

    default_path = "output/findings.json"
    path = st.sidebar.text_input("Findings JSON path", value=default_path)

    if not Path(path).exists():
        st.warning(f"No findings file at `{path}`. Run the scanner first:\n\n"
                    "`python src/scanner.py --project <project-id>`")
        return

    payload = load_payload(path)
    meta = payload["scan_metadata"]
    risk = payload["risk_summary"]
    findings = payload["findings"]
    df = pd.DataFrame(findings)

    st.caption(
        f"Project **{meta['project_id']}** | scanned **{meta['scan_time_utc']}** | "
        f"categories: {', '.join(meta['categories_scanned'])}"
    )

    cols = st.columns(6)
    cols[0].metric("Risk score", risk["risk_score"])
    for i, sev in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW"], start=1):
        cols[i].metric(sev.title(), risk["counts_by_severity"].get(sev, 0))
    cols[5].metric("Unable to verify", risk["unable_to_verify_count"])

    st.divider()

    with st.sidebar:
        st.header("Filters")
        categories = sorted(df["category"].unique()) if not df.empty else []
        severities = [s for s in SEVERITY_ORDER if not df.empty and s in df["severity"].unique()]
        statuses = sorted(df["status"].unique()) if not df.empty else []

        selected_categories = st.multiselect("Category", categories, default=categories)
        selected_severities = st.multiselect("Severity", severities, default=severities)
        selected_statuses = st.multiselect("Status", statuses, default=statuses)
        search = st.text_input("Search (resource / description)")

    if df.empty:
        st.info("No findings in this report.")
        return

    filtered = df[
        df["category"].isin(selected_categories)
        & df["severity"].isin(selected_severities)
        & df["status"].isin(selected_statuses)
    ]
    if search:
        mask = filtered["resource_id"].str.contains(search, case=False, na=False) | filtered[
            "description"
        ].str.contains(search, case=False, na=False)
        filtered = filtered[mask]

    st.subheader(f"Findings ({len(filtered)} of {len(df)})")
    sort_key = filtered["severity"].map({s: i for i, s in enumerate(SEVERITY_ORDER)})
    filtered = filtered.assign(_sort=sort_key).sort_values("_sort").drop(columns="_sort")

    st.dataframe(
        filtered[
            ["severity", "check_id", "category", "resource_id", "location", "title", "status"]
        ],
        use_container_width=True,
        hide_index=True,
        height=420,
    )

    st.subheader("Selected finding detail")
    if not filtered.empty:
        options = filtered.apply(lambda r: f"[{r['check_id']}] {r['resource_id']}", axis=1).tolist()
        choice = st.selectbox("Pick a finding to inspect", options)
        idx = options.index(choice)
        row = filtered.iloc[idx]
        st.markdown(f"**{row['title']}**")
        st.write(f"Category: `{row['category']}`  |  Severity: `{row['severity']}`  |  Location: `{row['location']}`")
        st.write(f"**Description:** {row['description']}")
        st.write(f"**Remediation:** {row['remediation']}")


if __name__ == "__main__":
    main()
