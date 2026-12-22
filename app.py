import os
import json
import tempfile
from pathlib import Path

import streamlit as st

from breachmap.scanner import scan_content
from breachmap.aws_scanner import scan_aws
from breachmap.analysis import (
    prioritize,
    build_attack_paths,
    compare_findings,
)
from breachmap.ai_assistant import explain_findings, generate_fix
from breachmap.reporting import markdown_report, write_pdf
from breachmap.rules import risk_score


# ============================================================
# BREACHMAP AI — PROFESSIONAL DASHBOARD
# Presentation improvements only. Core scanner functions remain.
# ============================================================

st.set_page_config(
    page_title="BreachMap AI | Cloud Security",
    page_icon="🛡️",
    layout="wide",
)


# -------------------- DISPLAY HELPERS ------------------------

def humanize_key(key):
    labels = {
        "cidr_blocks": "CIDR Blocks",
        "from_port": "From Port",
        "to_port": "To Port",
        "protocol": "Protocol",
        "identifier": "Database Identifier",
        "publicly_accessible": "Publicly Accessible",
        "storage_encrypted": "Storage Encrypted",
        "block_public_acls": "Block Public ACLs",
        "block_public_policy": "Block Public Policy",
        "ignore_public_acls": "Ignore Public ACLs",
        "restrict_public_buckets": "Restrict Public Buckets",
        "bucket": "Bucket",
        "acl": "ACL",
    }
    return labels.get(
        str(key),
        str(key).replace("_", " ").title()
    )


def clean_evidence(value):
    """Remove internal block markers from evidence."""

    if isinstance(value, dict):
        return {
            key: clean_evidence(child)
            for key, child in value.items()
            if key != "__is_block__"
        }

    if isinstance(value, list):
        return [clean_evidence(item) for item in value]

    return value


def parse_evidence(value):
    """Support dictionary, list and JSON-string evidence."""

    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return value

    return clean_evidence(value)


def format_evidence(value):
    """Convert technical evidence into readable table text."""

    value = parse_evidence(value)

    def flatten(item, prefix=""):
        lines = []

        if isinstance(item, dict):
            for key, child in item.items():
                if key == "__is_block__":
                    continue

                label = humanize_key(key)

                if isinstance(child, (dict, list)):
                    lines.extend(flatten(child, label))
                else:
                    lines.append(f"{label}: {child}")

        elif isinstance(item, list):
            for index, child in enumerate(item, start=1):
                if isinstance(child, dict):
                    heading = (
                        f"Ingress Rule {index}"
                        if "cidr_blocks" in child
                        else f"Item {index}"
                    )
                    lines.append(heading)
                    lines.extend(flatten(child))
                else:
                    lines.append(str(child))

        else:
            lines.append(f"{prefix}: {item}" if prefix else str(item))

        return lines

    return " | ".join(flatten(value)) if isinstance(
        value, (dict, list)
    ) else str(value)


def make_findings_table(findings):
    """Build a clean findings table without internal metadata."""

    rows = []

    for finding in findings:
        row = finding.to_dict()

        rows.append({
            "Rule ID": row.get("rule_id", ""),
            "Finding": row.get("title", ""),
            "Severity": row.get("severity", ""),
            "Resource": row.get("resource", ""),
            "Source": row.get("source", ""),
            "Evidence": format_evidence(row.get("evidence", "")),
        })

    return rows


def build_attack_graph_dot(paths):
    """
    Build a Graphviz diagram from the resource relationships
    returned by the attack-path analysis.
    """

    nodes = {}
    edges = []

    for path in paths:
        resources = path.get("resources", [])

        if isinstance(resources, str):
            resources = [resources]

        resources = [str(r) for r in resources if r]

        for resource in resources:
            nodes[resource] = resource

        for first, second in zip(resources, resources[1:]):
            edges.append((first, second))

    if not nodes:
        return None

    lines = [
        "digraph BreachMap {",
        'graph [rankdir=LR, bgcolor="transparent", pad="0.3", nodesep="0.55", ranksep="0.85"];',
        'node [shape=box, style="rounded,filled", fillcolor="#142b43", color="#42d9e8", fontcolor="#edf5ff", fontname="Arial", fontsize=10, margin="0.18,0.12"];',
        'edge [color="#42d9e8", fontcolor="#9fb8d1", fontname="Arial", fontsize=9, arrowsize=0.8];',
    ]

    node_ids = {}

    for index, resource in enumerate(nodes):
        node_id = f"resource_{index}"
        node_ids[resource] = node_id
        label = resource.replace('"', '\\"')
        lines.append(f'{node_id} [label="{label}"];')

    seen_edges = set()

    for first, second in edges:
        edge = (first, second)

        if edge in seen_edges:
            continue

        seen_edges.add(edge)

        lines.append(
            f'{node_ids[first]} -> {node_ids[second]} '
            '[label="potential relationship"];'
        )

    lines.append("}")

    return "\n".join(lines)


# -------------------- CUSTOM DESIGN --------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
  --bm-bg: #080d18;
  --bm-panel: #101a2b;
  --bm-line: rgba(148,163,184,.16);
  --bm-text: #e8eef8;
  --bm-muted: #91a0b8;
  --bm-cyan: #42d9e8;
}

.stApp {
  background:
    radial-gradient(ellipse at 12% 0%, rgba(41,105,170,.17), transparent 34%),
    radial-gradient(ellipse at 92% 8%, rgba(0,190,190,.10), transparent 30%),
    var(--bm-bg);
  color: var(--bm-text);
  font-family: 'DM Sans', sans-serif;
}

.block-container {
  max-width: 1500px;
  padding-top: 2rem;
  padding-bottom: 3rem;
}

h1,h2,h3 {
  font-family:'Space Grotesk',sans-serif !important;
  letter-spacing:-.035em;
}

h1 {font-size:2.35rem !important;font-weight:700 !important;}
h2 {font-size:1.45rem !important;}
h3 {font-size:1.08rem !important;}

p,label,li {color:var(--bm-text);}
[data-testid="stHeader"] {background:rgba(8,13,24,.78);}

[data-testid="stMetric"] {
  background:linear-gradient(145deg,#142237,#0d1727);
  border:1px solid var(--bm-line);
  border-radius:15px;
  padding:17px 18px;
}

[data-testid="stMetricLabel"] {
  color:var(--bm-muted) !important;
  font-size:.78rem !important;
}

[data-testid="stMetricValue"] {
  color:#f3f7ff !important;
  font-family:'Space Grotesk',sans-serif;
}

.stTabs [data-baseweb="tab-list"] {
  gap:8px;
  background:#0d1625;
  border:1px solid var(--bm-line);
  border-radius:13px;
  padding:7px;
  margin:16px 0 22px;
}

.stTabs [data-baseweb="tab"] {
  height:42px;
  border-radius:9px;
  color:#aab8cc;
  padding:0 17px;
  font-weight:600;
}

.stTabs [aria-selected="true"] {
  color:#06131c !important;
  background:linear-gradient(110deg,#4bd9e7,#7ba4ff) !important;
}

.stButton>button {
  border:1px solid rgba(89,211,231,.35);
  border-radius:10px;
  background:linear-gradient(110deg,#1a7890,#3159a7);
  color:white;
  font-weight:700;
  min-height:42px;
}

.stButton>button:hover {
  border-color:#65e7f1;
  color:white;
}

.stDownloadButton>button {
  border-radius:9px;
  background:#15243a;
  border:1px solid var(--bm-line);
  color:#dce9f8;
  font-weight:600;
}

.bm-hero {
  border:1px solid rgba(91,190,224,.24);
  border-radius:20px;
  padding:25px 28px;
  margin:0 0 18px;
  background:linear-gradient(110deg,#112a41,#0c1a2d 58%,#0e2435);
  box-shadow:0 18px 48px rgba(0,0,0,.18);
}

.bm-kicker {
  color:#58dce9;
  font-size:.72rem;
  font-weight:700;
  letter-spacing:.16em;
  text-transform:uppercase;
}

.bm-title {
  font-family:'Space Grotesk',sans-serif;
  color:#f3f7ff;
  font-size:2.15rem;
  font-weight:700;
  margin:5px 0 3px;
}

.bm-sub {
  color:#a9bad0;
  font-size:.94rem;
  margin:0;
  max-width:760px;
}

.bm-status {
  display:inline-block;
  margin-top:15px;
  padding:5px 10px;
  border-radius:20px;
  border:1px solid rgba(68,211,167,.3);
  background:rgba(37,170,128,.10);
  color:#75e4bd;
  font-size:.72rem;
  font-weight:700;
}

.bm-section {
  display:flex;
  align-items:center;
  gap:10px;
  margin:24px 0 12px;
}

.bm-section-mark {
  width:4px;
  height:22px;
  border-radius:5px;
  background:linear-gradient(#4ce0e7,#638cff);
}

.bm-section-title {
  font-family:'Space Grotesk',sans-serif;
  font-size:1.12rem;
  font-weight:700;
  color:#e9f2ff;
}

.bm-section-note {
  font-size:.78rem;
  color:#91a0b8;
  margin-left:auto;
}

.bm-panel {
  background:linear-gradient(145deg,#111d30,#0c1625);
  border:1px solid var(--bm-line);
  border-radius:15px;
  padding:16px 18px;
  margin:8px 0 14px;
}

.bm-panel-label {
  font-size:.7rem;
  color:#8ea2bd;
  letter-spacing:.12em;
  text-transform:uppercase;
  font-weight:700;
}

.bm-panel-value {
  font-family:'Space Grotesk',sans-serif;
  font-size:1.25rem;
  color:#edf5ff;
  font-weight:700;
  margin-top:5px;
}

.bm-panel-help {
  font-size:.82rem;
  color:#9eafc5;
  margin-top:3px;
}

.bm-muted {
  color:#9aabc1;
  font-size:.84rem;
}

.bm-severity {
  background:linear-gradient(145deg,#142237,#0d1727);
  border:1px solid var(--bm-line);
  border-radius:12px;
  padding:13px;
  text-align:center;
}

.bm-severity-label {
  color:#9aabc1;
  font-size:.72rem;
  font-weight:700;
  letter-spacing:.08em;
}

.bm-severity-value {
  font-family:'Space Grotesk',sans-serif;
  font-size:1.65rem;
  font-weight:700;
  color:#edf5ff;
  margin-top:4px;
}

div[data-testid="stAlert"] {border-radius:12px;}
hr {border-color:var(--bm-line) !important;}
</style>
""", unsafe_allow_html=True)


# -------------------- HERO -----------------------------------

st.markdown("""
<div class="bm-hero">
  <div class="bm-kicker">
    Cloud posture · threat context · remediation
  </div>
  <div class="bm-title">
    BreachMap <span style="color:#55dce8">AI</span>
  </div>
  <p class="bm-sub">
    An intelligent cloud security workspace to detect
    misconfigurations, map potential attack paths and verify remediation.
  </p>
  <span class="bm-status">● READ-ONLY SECURITY ANALYSIS</span>
</div>
""", unsafe_allow_html=True)

st.warning(
    "Read-only analysis. No cloud resources are changed. "
    "Review all recommendations before applying."
)


# -------------------- SESSION STATE --------------------------

if "latest" not in st.session_state:
    st.session_state.latest = None

if "baseline" not in st.session_state:
    st.session_state.baseline = None


# -------------------- NAVIGATION TABS ------------------------

tab1, tab2, tab3, tab4 = st.tabs([
    "⌕  File Scanner",
    "☁  Live AWS Scan",
    "✓  Fix Verification",
    "✦  AI Analyst",
])


# ==================== FILE SCANNER ===========================

with tab1:

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Infrastructure file analysis</span>
      <span class="bm-section-note">Terraform · HCL · JSON</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="bm-panel">
      <div class="bm-panel-label">Static security inspection</div>
      <div class="bm-panel-value">Scan infrastructure before deployment</div>
      <div class="bm-panel-help">
        Upload an infrastructure file or load the included insecure demo
        to explore detected risks.
      </div>
    </div>
    """, unsafe_allow_html=True)

    upload = st.file_uploader(
        "Choose Terraform (.tf/.hcl) or JSON file",
        type=["tf", "hcl", "json"]
    )

    if upload and st.button("Run file security scan", type="primary"):
        try:
            raw = upload.getvalue().decode("utf-8")
            result = scan_content(raw, upload.name)

            if result.errors:
                st.error(
                    "The uploaded file could not be scanned: "
                    + "; ".join(result.errors)
                )
            else:
                st.session_state.latest = result
                st.session_state.baseline = result.findings

                st.success("Infrastructure scan completed successfully.")

        except UnicodeDecodeError:
            st.error("The uploaded file must be valid UTF-8 text.")

    if st.button("Load built-in insecure demo"):

        try:
            demo = Path("examples/insecure_demo.tf").read_text(
                encoding="utf-8"
            )

            result = scan_content(demo, "insecure_demo.tf")

            st.session_state.latest = result
            st.session_state.baseline = result.findings

            st.success("Built-in security demonstration loaded.")

        except OSError as error:
            st.error(f"Could not load the demo file: {error}")


# ==================== LIVE AWS SCAN ==========================

with tab2:

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">AWS environment assessment</span>
      <span class="bm-section-note">Read-only · Boto3</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="bm-panel">
      <div class="bm-panel-label">Cloud account connection</div>
      <div class="bm-panel-value">Inspect supported AWS security controls</div>
      <div class="bm-panel-help">
        Use an existing AWS profile, environment credentials
        or an attached IAM role.
      </div>
    </div>
    """, unsafe_allow_html=True)

    region = st.text_input(
        "AWS region",
        value=os.getenv("AWS_REGION", "us-east-1")
    )

    profile = st.text_input(
        "AWS profile (optional)",
        value=os.getenv("AWS_PROFILE", "")
    )

    st.caption(
        "Recommended: use a dedicated read-only IAM role. "
        "Never paste access keys into this app."
    )

    if st.button("Start read-only AWS scan", type="primary"):

        with st.spinner("Scanning selected AWS services..."):
            try:
                result = scan_aws(
                    region=region,
                    profile=profile or None
                )

                st.session_state.latest = result
                st.session_state.baseline = result.findings

                st.success("AWS assessment completed.")

            except Exception as error:
                st.error(f"AWS scan failed: {error}")


# ==================== FIX VERIFICATION =======================

with tab3:

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Remediation verification</span>
      <span class="bm-section-note">Before / after comparison</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="bm-panel">
      <div class="bm-panel-label">Change validation</div>
      <div class="bm-panel-value">Confirm that security findings are resolved</div>
      <div class="bm-panel-help">
        Upload the original and updated infrastructure files.
        Findings are compared using rule/resource fingerprints.
      </div>
    </div>
    """, unsafe_allow_html=True)

    before = st.file_uploader(
        "Baseline file (before changes)",
        type=["tf", "hcl", "json"],
        key="before"
    )

    after = st.file_uploader(
        "Updated file (after changes)",
        type=["tf", "hcl", "json"],
        key="after"
    )

    if st.button("Verify remediation", type="primary"):

        if not before or not after:
            st.warning(
                "Select both a baseline file and an updated file "
                "before comparing."
            )

        else:
            try:
                b = scan_content(
                    before.getvalue().decode("utf-8"),
                    before.name
                )

                a = scan_content(
                    after.getvalue().decode("utf-8"),
                    after.name
                )

            except UnicodeDecodeError:
                st.error("Both files must be valid UTF-8 text.")
                b = a = None

            if b is not None and a is not None:

                if b.errors or a.errors:
                    st.error(
                        "Could not scan both files: "
                        + "; ".join(b.errors + a.errors)
                    )

                else:
                    diff = compare_findings(b.findings, a.findings)

                    c1, c2, c3 = st.columns(3)

                    c1.metric("Resolved", len(diff["resolved"]))
                    c2.metric("Remaining", len(diff["remaining"]))
                    c3.metric("New findings", len(diff["new"]))

                    if diff["verified"]:
                        st.success(
                            "Some findings resolved and no new findings detected."
                        )
                    else:
                        st.warning(
                            "Verification is incomplete: inspect "
                            "remaining/new findings and scan warnings."
                        )

                    st.json(diff)


# ==================== AI ANALYST =============================

with tab4:

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">AI security analyst</span>
      <span class="bm-section-note">Explain · prioritise · guide</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("""
    <div class="bm-panel">
      <div class="bm-panel-label">Finding intelligence</div>
      <div class="bm-panel-value">Turn technical findings into clear next steps</div>
      <div class="bm-panel-help">
        Rule-based explanations work offline.
        Configure OPENAI_API_KEY to enable optional AI explanations.
      </div>
    </div>
    """, unsafe_allow_html=True)

    if st.button("Analyze latest scan"):

        if st.session_state.latest:
            st.markdown(
                explain_findings(st.session_state.latest.findings)
            )
        else:
            st.info("Run a scan first.")


# ==================== SECURITY RESULTS =======================

result = st.session_state.latest

if result:

    # ---------------- POSTURE OVERVIEW -----------------------

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Security posture overview</span>
      <span class="bm-section-note">Latest completed scan</span>
    </div>
    """, unsafe_allow_html=True)

    c1, c2, c3 = st.columns(3)

    c1.metric("Resources inspected", result.scanned_resources)
    c2.metric("Security findings", len(result.findings))
    c3.metric("Risk score", f"{risk_score(result.findings)}/100")

    # ---------------- SEVERITY DISTRIBUTION ------------------

    counts = result.summary()

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Severity distribution</span>
    </div>
    """, unsafe_allow_html=True)

    severity_order = [
        ("CRITICAL", "#ff5b6e"),
        ("HIGH", "#ff9b54"),
        ("MEDIUM", "#f4c95d"),
        ("LOW", "#55c7a3"),
        ("INFO", "#6fa8ff"),
    ]

    severity_columns = st.columns(5)

    for column, (severity, color) in zip(
        severity_columns, severity_order
    ):
        value = counts.get(severity, 0)

        with column:
            st.markdown(
                f"""
                <div class="bm-severity">
                  <div class="bm-severity-label" style="color:{color}">
                    {severity}
                  </div>
                  <div class="bm-severity-value">{value}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

    if result.errors:
        with st.expander("Scan warnings / errors"):
            st.write(result.errors)

    # ---------------- PRIORITISED FINDINGS -------------------

    ordered = prioritize(result.findings)

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Prioritised security findings</span>
      <span class="bm-section-note">Highest risk first</span>
    </div>
    """, unsafe_allow_html=True)

    findings_table = make_findings_table(ordered)

    if findings_table:
        st.dataframe(
            findings_table,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Rule ID": st.column_config.TextColumn("Rule ID"),
                "Finding": st.column_config.TextColumn("Finding"),
                "Severity": st.column_config.TextColumn("Severity"),
                "Resource": st.column_config.TextColumn("Resource"),
                "Source": st.column_config.TextColumn("Source"),
                "Evidence": st.column_config.TextColumn(
                    "Evidence",
                    width="large"
                ),
            },
        )
    else:
        st.success("No security findings detected.")

    # ---------------- ATTACK PATH INTELLIGENCE ---------------

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Attack path intelligence</span>
      <span class="bm-section-note">Heuristic relationship analysis</span>
    </div>
    """, unsafe_allow_html=True)

    graph = build_attack_paths(ordered)

    st.caption(graph["note"])

    paths = graph.get("paths", [])

    if paths:

        dot_graph = build_attack_graph_dot(paths)

        if dot_graph:
            st.graphviz_chart(
                dot_graph,
                use_container_width=True
            )
        else:
            st.info(
                "Potential attack-path hypotheses were found, "
                "but no resource relationship diagram could be built."
            )

        st.markdown("#### Potential attack-path hypotheses")

        for index, path in enumerate(paths, start=1):

            title = (
                f"{index}. {path['title']} — "
                f"{path['severity']} · "
                f"Heuristic score {path['heuristic_score']}/100"
            )

            with st.expander(title):

                st.write(path["rationale"])

                st.markdown("**Related resources**")

                for resource in path["resources"]:
                    st.markdown(f"- `{resource}`")

                st.warning(
                    "Validation required: this is a hypothesis, "
                    "not a confirmed exploit path."
                )

    else:
        st.info(
            "No multi-finding attack-path relationship was inferred. "
            "Individual findings may still require attention."
        )

    # ---------------- REMEDIATION WORKSPACE ------------------

    if ordered:

        st.markdown("""
        <div class="bm-section">
          <span class="bm-section-mark"></span>
          <span class="bm-section-title">Remediation workspace</span>
          <span class="bm-section-note">Suggested fix · review before use</span>
        </div>
        """, unsafe_allow_html=True)

        selected = st.selectbox(
            "Select a finding for a remediation proposal",
            ordered,
            format_func=lambda f: (
                f"{f.severity} — {f.title} ({f.resource})"
            )
        )

        st.code(generate_fix(selected), language="text")

        st.info(
            "Remediation proposals are suggestions only. "
            "Review and validate them before applying changes."
        )

    # ---------------- SECURITY REPORTING ---------------------

    st.markdown("""
    <div class="bm-section">
      <span class="bm-section-mark"></span>
      <span class="bm-section-title">Security reporting</span>
      <span class="bm-section-note">Export scan results</span>
    </div>
    """, unsafe_allow_html=True)

    report = markdown_report(
        ordered,
        result.scanned_resources,
        result.source_name,
        result.errors
    )

    st.download_button(
        "Download Markdown report",
        report,
        file_name="breachmap-report.md",
        mime="text/markdown"
    )

    if st.button("Generate PDF report"):

        try:
            output_path = (
                Path(tempfile.gettempdir())
                / "breachmap-report.pdf"
            )

            write_pdf(report, output_path)

            st.download_button(
                "Download PDF report",
                output_path.read_bytes(),
                file_name="breachmap-report.pdf",
                mime="application/pdf"
            )

            st.success("PDF report generated successfully.")

        except Exception as error:
            st.error(f"PDF generation failed: {error}")


# -------------------- FOOTER ---------------------------------

st.markdown("""
<div style="
    text-align:center;
    color:#6f819a;
    font-size:.72rem;
    padding:28px 0 4px;
    border-top:1px solid rgba(148,163,184,.12);
    margin-top:35px;
">
    BREACHMAP AI · CLOUD SECURITY INTELLIGENCE · READ-ONLY BY DESIGN
</div>
""", unsafe_allow_html=True)




