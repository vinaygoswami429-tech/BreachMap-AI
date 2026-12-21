import os, tempfile
from pathlib import Path
import streamlit as st
from breachmap.scanner import scan_content
from breachmap.aws_scanner import scan_aws
from breachmap.analysis import prioritize, build_attack_paths, attack_path_mermaid, compare_findings
from breachmap.ai_assistant import explain_findings, generate_fix
from breachmap.reporting import markdown_report, write_pdf
from breachmap.rules import risk_score

# ---------------------------------------------------------------------
# BreachMap AI — presentation layer
# The scanner, analysis, AI, verification and reporting calls below are
# intentionally kept unchanged. This file focuses on the dashboard UI.
# ---------------------------------------------------------------------
st.set_page_config(page_title="BreachMap AI | Cloud Security", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
  --bm-bg: #080d18;
  --bm-panel: #101a2b;
  --bm-panel-2: #0d1625;
  --bm-line: rgba(148,163,184,.16);
  --bm-text: #e8eef8;
  --bm-muted: #91a0b8;
  --bm-cyan: #42d9e8;
  --bm-blue: #648cff;
}
.stApp {
  background:
    radial-gradient(ellipse at 12% 0%, rgba(41,105,170,.17), transparent 34%),
    radial-gradient(ellipse at 92% 8%, rgba(0,190,190,.10), transparent 30%),
    var(--bm-bg);
  color: var(--bm-text);
  font-family: 'DM Sans', sans-serif;
}
.block-container {max-width: 1500px; padding-top: 2rem; padding-bottom: 3rem;}
h1,h2,h3 {font-family:'Space Grotesk',sans-serif !important; letter-spacing:-.035em;}
h1 {font-size:2.35rem !important; font-weight:700 !important;}
h2 {font-size:1.45rem !important;}
h3 {font-size:1.08rem !important;}
p, label, li {color:var(--bm-text);}
[data-testid="stHeader"] {background:rgba(8,13,24,.78);}
[data-testid="stMetric"] {
  background:linear-gradient(145deg, rgba(20,34,55,.96), rgba(13,23,39,.96));
  border:1px solid var(--bm-line);
  border-radius:15px;
  padding:17px 18px;
  box-shadow:0 10px 30px rgba(0,0,0,.12);
}
[data-testid="stMetricLabel"] {color:var(--bm-muted) !important; font-size:.78rem !important;}
[data-testid="stMetricValue"] {color:#f3f7ff !important; font-family:'Space Grotesk',sans-serif;}
.stTabs [data-baseweb="tab-list"] {
  gap:8px; background:#0d1625; border:1px solid var(--bm-line);
  border-radius:13px; padding:7px; margin:16px 0 22px;
}
.stTabs [data-baseweb="tab"] {
  height:42px; border-radius:9px; color:#aab8cc; padding:0 17px;
  font-weight:600; background:transparent;
}
.stTabs [aria-selected="true"] {
  color:#06131c !important; background:linear-gradient(110deg,#4bd9e7,#7ba4ff) !important;
}
.stButton>button {
  border:1px solid rgba(89,211,231,.35); border-radius:10px;
  background:linear-gradient(110deg,#1a7890,#3159a7);
  color:white; font-weight:700; min-height:42px;
  box-shadow:0 7px 18px rgba(18,110,150,.16);
}
.stButton>button:hover {border-color:#65e7f1; color:white; transform:translateY(-1px);}
.stDownloadButton>button {
  border-radius:9px; background:#15243a; border:1px solid var(--bm-line);
  color:#dce9f8; font-weight:600;
}
[data-testid="stFileUploader"], [data-testid="stTextInput"], [data-testid="stSelectbox"] {
  background:rgba(15,26,43,.72); border-radius:12px;
}
[data-testid="stDataFrame"] {
  border:1px solid var(--bm-line); border-radius:12px; overflow:hidden;
}
hr {border-color:var(--bm-line) !important;}
.bm-hero {
  border:1px solid rgba(91,190,224,.24); border-radius:20px;
  padding:25px 28px; margin:0 0 18px;
  background:
    linear-gradient(110deg,rgba(17,42,65,.96),rgba(12,26,45,.96) 58%,rgba(14,36,53,.92));
  box-shadow:0 18px 48px rgba(0,0,0,.18);
  position:relative; overflow:hidden;
}
.bm-hero:after {
  content:""; position:absolute; width:230px; height:230px; right:-70px; top:-105px;
  border:1px solid rgba(66,217,232,.17); border-radius:50%;
  box-shadow:0 0 0 22px rgba(66,217,232,.025),0 0 0 48px rgba(66,217,232,.02);
}
.bm-kicker {color:#58dce9; font-size:.72rem; font-weight:700; letter-spacing:.16em; text-transform:uppercase;}
.bm-title {font-family:'Space Grotesk',sans-serif; color:#f3f7ff; font-size:2.15rem; font-weight:700; margin:5px 0 3px;}
.bm-sub {color:#a9bad0; font-size:.94rem; margin:0; max-width:760px;}
.bm-status {display:inline-block; margin-top:15px; padding:5px 10px; border-radius:20px;
  border:1px solid rgba(68,211,167,.3); background:rgba(37,170,128,.10);
  color:#75e4bd; font-size:.72rem; font-weight:700; letter-spacing:.04em;}
.bm-section {display:flex; align-items:center; gap:10px; margin:22px 0 10px;}
.bm-section-mark {width:4px;height:22px;border-radius:5px;background:linear-gradient(#4ce0e7,#638cff);}
.bm-section-title {font-family:'Space Grotesk',sans-serif;font-size:1.12rem;font-weight:700;color:#e9f2ff;}
.bm-section-note {font-size:.78rem;color:#91a0b8;margin-left:auto;}
.bm-panel {
  background:linear-gradient(145deg,rgba(17,29,48,.96),rgba(12,22,37,.96));
  border:1px solid var(--bm-line); border-radius:15px; padding:16px 18px;
  margin:8px 0 14px;
}
.bm-panel-label {font-size:.7rem; color:#8ea2bd; letter-spacing:.12em; text-transform:uppercase; font-weight:700;}
.bm-panel-value {font-family:'Space Grotesk',sans-serif;font-size:1.25rem;color:#edf5ff;font-weight:700;margin-top:5px;}
.bm-panel-help {font-size:.82rem;color:#9eafc5;margin-top:3px;}
.bm-muted {color:#9aabc1;font-size:.84rem;}
div[data-testid="stAlert"] {border-radius:12px;}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="bm-hero">
  <div class="bm-kicker">Cloud posture · threat context · remediation</div>
  <div class="bm-title">BreachMap <span style="color:#55dce8">AI</span></div>
  <p class="bm-sub">An intelligent cloud security workspace to detect misconfigurations, map potential attack paths and verify remediation.</p>
  <span class="bm-status">● READ-ONLY SECURITY ANALYSIS</span>
</div>
""", unsafe_allow_html=True)

st.warning("Read-only analysis. No cloud resources are changed. Review all recommendations before applying.")

if "latest" not in st.session_state: st.session_state.latest = None
if "baseline" not in st.session_state: st.session_state.baseline = None

tab1, tab2, tab3, tab4 = st.tabs(["⌕  File Scanner", "☁  Live AWS Scan", "✓  Fix Verification", "✦  AI Analyst"])

with tab1:
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Infrastructure file analysis</span><span class="bm-section-note">Terraform · HCL · JSON</span></div>', unsafe_allow_html=True)
    st.markdown('<div class="bm-panel"><div class="bm-panel-label">Static security inspection</div><div class="bm-panel-value">Scan infrastructure before deployment</div><div class="bm-panel-help">Upload an infrastructure file or load the included insecure demo to explore detected risks.</div></div>', unsafe_allow_html=True)
    upload = st.file_uploader("Choose Terraform (.tf/.hcl) or JSON file", type=["tf","hcl","json"])
    if upload and st.button("Run file security scan", type="primary"):
        try:
            raw = upload.getvalue().decode("utf-8")
            result = scan_content(raw, upload.name)
            if result.errors:
                st.error("The uploaded file could not be scanned: " + "; ".join(result.errors))
            else:
                st.session_state.latest = result
                st.session_state.baseline = result.findings
        except UnicodeDecodeError:
            st.error("The uploaded file must be valid UTF-8 text.")
    if st.button("Load built-in insecure demo"):
        demo = Path("examples/insecure_demo.tf").read_text(encoding="utf-8")
        result = scan_content(demo, "insecure_demo.tf")
        st.session_state.latest = result
        st.session_state.baseline = result.findings

with tab2:
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">AWS environment assessment</span><span class="bm-section-note">Read-only · Boto3</span></div>', unsafe_allow_html=True)
    st.markdown('<div class="bm-panel"><div class="bm-panel-label">Cloud account connection</div><div class="bm-panel-value">Inspect supported AWS security controls</div><div class="bm-panel-help">Use an existing AWS profile, environment credentials or an attached IAM role.</div></div>', unsafe_allow_html=True)
    region = st.text_input("AWS region", value=os.getenv("AWS_REGION", "us-east-1"))
    profile = st.text_input("AWS profile (optional)", value=os.getenv("AWS_PROFILE", ""))
    st.caption("Recommended: use a dedicated read-only IAM role. Never paste access keys into this app.")
    if st.button("Start read-only AWS scan", type="primary"):
        with st.spinner("Scanning selected AWS services..."):
            result = scan_aws(region=region, profile=profile or None)
            st.session_state.latest = result
            st.session_state.baseline = result.findings

with tab3:
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Remediation verification</span><span class="bm-section-note">Before / after comparison</span></div>', unsafe_allow_html=True)
    st.markdown('<div class="bm-panel"><div class="bm-panel-label">Change validation</div><div class="bm-panel-value">Confirm that security findings are resolved</div><div class="bm-panel-help">Upload the original and updated infrastructure files. Findings are compared using rule/resource fingerprints.</div></div>', unsafe_allow_html=True)
    before = st.file_uploader("Baseline file (before changes)", type=["tf","hcl","json"], key="before")
    after = st.file_uploader("Updated file (after changes)", type=["tf","hcl","json"], key="after")
    if st.button("Verify remediation", type="primary"):
        if not before or not after:
            st.warning("Select both a baseline file and an updated file before comparing.")
        else:
            try:
                b = scan_content(before.getvalue().decode("utf-8"), before.name)
                a = scan_content(after.getvalue().decode("utf-8"), after.name)
            except UnicodeDecodeError:
                st.error("Both files must be valid UTF-8 text.")
                b = a = None
            if b is not None and a is not None:
                if b.errors or a.errors:
                    st.error("Could not scan both files: " + "; ".join(b.errors + a.errors))
                else:
                    diff = compare_findings(b.findings, a.findings)
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Resolved", len(diff["resolved"]))
                    c2.metric("Remaining", len(diff["remaining"]))
                    c3.metric("New findings", len(diff["new"]))
                    st.info("Some findings resolved and no new findings detected." if diff["verified"] else "Verification is incomplete: inspect remaining/new findings and scan warnings.")
                    st.json(diff)

with tab4:
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">AI security analyst</span><span class="bm-section-note">Explain · prioritise · guide</span></div>', unsafe_allow_html=True)
    st.markdown('<div class="bm-panel"><div class="bm-panel-label">Finding intelligence</div><div class="bm-panel-value">Turn technical findings into clear next steps</div><div class="bm-panel-help">Rule-based explanations work offline. Configure OPENAI_API_KEY to enable optional AI explanations.</div></div>', unsafe_allow_html=True)
    if st.button("Analyze latest scan"):
        if st.session_state.latest:
            st.markdown(explain_findings(st.session_state.latest.findings))
        else: st.info("Run a scan first.")

result = st.session_state.latest
if result:
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Security posture overview</span><span class="bm-section-note">Latest completed scan</span></div>', unsafe_allow_html=True)
    c1,c2,c3 = st.columns(3)
    c1.metric("Resources inspected", result.scanned_resources)
    c2.metric("Security findings", len(result.findings))
    c3.metric("Risk score", f"{risk_score(result.findings)}/100")
    counts = result.summary()
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Severity distribution</span></div>', unsafe_allow_html=True)
    st.write(counts)
    if result.errors:
        with st.expander("Scan warnings / errors"): st.write(result.errors)

    ordered = prioritize(result.findings)
    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Prioritised security findings</span><span class="bm-section-note">Highest risk first</span></div>', unsafe_allow_html=True)
    st.dataframe([f.to_dict() for f in ordered], use_container_width=True)

    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Attack path intelligence</span><span class="bm-section-note">Heuristic relationship analysis</span></div>', unsafe_allow_html=True)
    graph = build_attack_paths(ordered)
    st.caption(graph["note"])
    if graph["nodes"]:
        st.code(attack_path_mermaid(graph), language="mermaid")
    if graph.get("paths"):
        st.markdown("**Potential attack-path hypotheses**")
        for index, path in enumerate(graph["paths"], start=1):
            with st.expander(f"{index}. {path['title']} — {path['severity']} · heuristic score {path['heuristic_score']}/100"):
                st.write(path["rationale"])
                st.write("Resources:", ", ".join(path["resources"]))
                st.warning("Validation required: this is a hypothesis, not a confirmed exploit path.")
    else:
        st.info("No multi-finding attack-path relationship was inferred. Individual findings may still require attention.")

    if ordered:
        st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Remediation workspace</span><span class="bm-section-note">Suggested fix · review before use</span></div>', unsafe_allow_html=True)
        selected = st.selectbox("Select a finding for a remediation proposal", ordered, format_func=lambda f: f"{f.severity} — {f.title} ({f.resource})")
        st.code(generate_fix(selected), language="text")

    st.markdown('<div class="bm-section"><span class="bm-section-mark"></span><span class="bm-section-title">Security reporting</span><span class="bm-section-note">Export scan results</span></div>', unsafe_allow_html=True)
    report = markdown_report(ordered, result.scanned_resources, result.source_name, result.errors)
    st.download_button("Download Markdown report", report, file_name="breachmap-report.md")
    if st.button("Generate PDF report"):
        try:
            out = Path(tempfile.gettempdir()) / "breachmap-report.pdf"
            write_pdf(report, out)
            st.download_button("Download PDF report", out.read_bytes(), file_name="breachmap-report.pdf", mime="application/pdf")
        except Exception as e: st.error(str(e))

st.markdown('<div style="text-align:center;color:#6f819a;font-size:.72rem;padding:28px 0 4px;border-top:1px solid rgba(148,163,184,.12);margin-top:35px;">BREACHMAP AI · CLOUD SECURITY INTELLIGENCE · READ-ONLY BY DESIGN</div>', unsafe_allow_html=True)
