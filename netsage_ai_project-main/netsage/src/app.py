"""
NetSage AI — Streamlit Operations Dashboard (app.py)
====================================================

Interactive dashboard for the NetSage AI network troubleshooting assistant.
Features:
  1. Case Browser — select and view any of the 30 Packet Tracer lab cases
  2. Deterministic Checker — view rule-based findings before AI diagnosis
  3. AI Diagnosis — structured root cause, OSI layer, evidence, fix steps
  4. Human-in-the-Loop Review — Accept / Edit / Reject each diagnosis
  5. Dashboard — charts of issue types, severity distribution, AI agreement
  6. Audit Log — record of reviewer decisions and corrections

Run:
    streamlit run app.py
"""

import json
import csv
import os
import sys
from pathlib import Path
from datetime import datetime

import pandas as pd
import streamlit as st

# Ensure src/ is on the path
sys.path.insert(0, str(Path(__file__).parent))

from checker import RuleChecker
from engine import DiagnosticEngine

# ──────────────────────────────────────────────────────────────────────────────
# Configuration & page setup
# ──────────────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="NetSage AI — Network Troubleshooting Assistant",
    page_icon="🔧",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for a polished look
st.markdown("""
<style>
    .main-header {
        font-size: 2rem;
        font-weight: 700;
        color: #1a73e8;
        margin-bottom: 0.5rem;
    }
    .sub-header {
        font-size: 1.1rem;
        color: #5f6368;
        margin-bottom: 1.5rem;
    }
    .metric-card {
        background: #f8f9fa;
        border-radius: 8px;
        padding: 1rem;
        text-align: center;
    }
    .severity-high { color: #d93025; font-weight: bold; }
    .severity-medium { color: #f9ab00; font-weight: bold; }
    .severity-low { color: #1e8e3e; font-weight: bold; }
    .diagnosis-box {
        background: #e8f0fe;
        border-left: 4px solid #1a73e8;
        padding: 1rem;
        border-radius: 4px;
        margin: 0.5rem 0;
    }
    .evidence-box {
        background: #fef7e0;
        border-left: 4px solid #f9ab00;
        padding: 0.75rem;
        border-radius: 4px;
        margin: 0.25rem 0;
        font-family: monospace;
        font-size: 0.85rem;
    }
    .fix-box {
        background: #e6f4ea;
        border-left: 4px solid #1e8e3e;
        padding: 0.75rem;
        border-radius: 4px;
        margin: 0.25rem 0;
        font-family: monospace;
        font-size: 0.85rem;
    }
    .checker-finding {
        background: #fce8e6;
        border-left: 4px solid #d93025;
        padding: 0.5rem;
        border-radius: 4px;
        margin: 0.25rem 0;
    }
</style>
""", unsafe_allow_html=True)


# ──────────────────────────────────────────────────────────────────────────────
# Data loading (cached)
# ──────────────────────────────────────────────────────────────────────────────

@st.cache_data
def load_data():
    base = Path(__file__).parent.parent
    cases_csv = base / "data" / "cases.csv"
    df = pd.read_csv(cases_csv)
    engine = DiagnosticEngine(cases_csv)
    results = engine.diagnose_all()
    summary = engine.summary(results)
    return df, results, summary


@st.cache_data
def load_review_log():
    """Load or initialise the review log."""
    base = Path(__file__).parent.parent
    log_path = base / "outputs" / "review_log.json"
    if log_path.exists():
        with open(log_path) as f:
            return json.load(f)
    return {}


def save_review_log(log: dict):
    base = Path(__file__).parent.parent
    log_path = base / "outputs" / "review_log.json"
    log_path.parent.mkdir(exist_ok=True)
    with open(log_path, "w") as f:
        json.dump(log, f, indent=2)


# ──────────────────────────────────────────────────────────────────────────────
# Sidebar
# ──────────────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🔧 NetSage AI")
    st.markdown("**Network Troubleshooting Assistant**")
    st.markdown("---")
    st.markdown("Navigation:")
    page = st.radio(
        "Go to",
        ["📊 Dashboard", "🔍 Case Browser", "🤖 AI Diagnosis & Review", "📝 Audit Log"],
        label_visibility="collapsed",
    )
    st.markdown("---")
    st.markdown("**About**")
    st.caption(
        "NetSage AI combines deterministic rule-based checks with "
        "structured AI diagnosis for Cisco Packet Tracer network faults. "
        "Every diagnosis requires human review before deployment."
    )


# Load data
df, results, summary = load_data()
review_log = load_review_log()

# Ensure every case has a review entry
for r in results:
    if r["case_id"] not in review_log:
        review_log[r["case_id"]] = {
            "status": "pending",
            "reviewer": "",
            "notes": "",
            "edited_fix_steps": None,
            "timestamp": None,
        }


# ──────────────────────────────────────────────────────────────────────────────
# Page: Dashboard
# ──────────────────────────────────────────────────────────────────────────────

if page == "📊 Dashboard":
    st.markdown('<div class="main-header">NetSage AI Dashboard</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Overview of issue types, severity, and AI vs. human agreement</div>', unsafe_allow_html=True)

    # Top metrics
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Cases", summary["total_cases"])
    with col2:
        st.metric("AI Accuracy", f"{summary['ai_accuracy']}%")
    with col3:
        st.metric("Checker Coverage", f"{summary['checker_coverage']}%")
    with col4:
        reviewed = sum(1 for v in review_log.values() if v["status"] != "pending")
        st.metric("Reviewed", f"{reviewed}/{len(review_log)}")

    st.markdown("---")

    col_left, col_right = st.columns(2)

    with col_left:
        st.markdown("### Cases by Concept Tag")
        concept_df = pd.DataFrame(
            list(summary["by_concept_tag"].items()),
            columns=["Concept", "Count"],
        ).sort_values("Count", ascending=True)
        st.bar_chart(concept_df.set_index("Concept"), height=350)

        st.markdown("### Cases by OSI Layer")
        osi_df = pd.DataFrame(
            list(summary["by_osi_layer"].items()),
            columns=["OSI Layer", "Count"],
        ).sort_values("Count", ascending=True)
        st.bar_chart(osi_df.set_index("OSI Layer"), height=250)

    with col_right:
        st.markdown("### Cases by Severity")
        sev_df = pd.DataFrame(
            list(summary["by_severity"].items()),
            columns=["Severity", "Count"],
        )
        st.bar_chart(sev_df.set_index("Severity"), height=350)

        st.markdown("### AI vs. Checker Agreement")
        ai_correct = summary["ai_correct"]
        ai_wrong = summary["total_cases"] - ai_correct
        chk_detected = summary["checker_detected"]
        chk_missed = summary["total_cases"] - chk_detected
        agreement_df = pd.DataFrame({
            "Result": ["AI Correct", "AI Wrong", "Checker Detected", "Checker Missed"],
            "Count": [ai_correct, ai_wrong, chk_detected, chk_missed],
        })
        st.bar_chart(agreement_df.set_index("Result"), height=250)

    # Case table
    st.markdown("---")
    st.markdown("### All Cases")
    table_data = []
    for r in results:
        rev = review_log.get(r["case_id"], {})
        table_data.append({
            "Case ID": r["case_id"],
            "Concept": r["concept_tag"],
            "Severity": r["severity"],
            "OSI Layer": r["osi_layer"],
            "AI Correct": "✓" if r["ai_correct"] else "✗",
            "Checker": "✓" if r["checker_result"]["status"] == "ERRORS_DETECTED" else "✗",
            "Review": rev.get("status", "pending").title(),
        })
    st.dataframe(pd.DataFrame(table_data), use_container_width=True, hide_index=True)


# ──────────────────────────────────────────────────────────────────────────────
# Page: Case Browser
# ──────────────────────────────────────────────────────────────────────────────

elif page == "🔍 Case Browser":
    st.markdown('<div class="main-header">Case Browser</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Browse all 30 troubleshooting cases from Packet Tracer labs</div>', unsafe_allow_html=True)

    # Filters
    col1, col2, col3 = st.columns(3)
    with col1:
        concept_filter = st.selectbox(
            "Filter by Concept",
            ["All"] + sorted(df["concept_tag"].unique()),
        )
    with col2:
        severity_filter = st.selectbox(
            "Filter by Severity",
            ["All"] + sorted(df["severity"].unique()),
        )
    with col3:
        osi_filter = st.selectbox(
            "Filter by OSI Layer",
            ["All"] + sorted(df["osi_layer"].unique()),
        )

    filtered = df.copy()
    if concept_filter != "All":
        filtered = filtered[filtered["concept_tag"] == concept_filter]
    if severity_filter != "All":
        filtered = filtered[filtered["severity"] == severity_filter]
    if osi_filter != "All":
        filtered = filtered[filtered["osi_layer"] == osi_filter]

    st.markdown(f"**Showing {len(filtered)} of {len(df)} cases**")

    for _, row in filtered.iterrows():
        sev_class = f"severity-{row['severity'].lower()}"
        with st.expander(f"{row['case_id']} — {row['symptom']}  |  {row['concept_tag']}  |  <span class='{sev_class}'>{row['severity']}</span>"):
            st.markdown(f"**Case ID:** {row['case_id']}")
            st.markdown(f"**Symptom:** {row['symptom']}")
            st.markdown(f"**Topology:** {row['topology_note']}")
            st.markdown(f"**Concept:** {row['concept_tag']}")
            st.markdown(f"**OSI Layer:** {row['osi_layer']}")
            st.markdown(f"**Severity:** {row['severity']}")
            st.markdown(f"**Expected Fault:** {row['expected_fault']}")
            st.markdown("**Show Outputs:**")
            st.code(row["show_outputs"], language="text")


# ──────────────────────────────────────────────────────────────────────────────
# Page: AI Diagnosis & Review (HITL)
# ──────────────────────────────────────────────────────────────────────────────

elif page == "🤖 AI Diagnosis & Review":
    st.markdown('<div class="main-header">AI Diagnosis & Human Review</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">View AI diagnosis, review evidence, and approve, edit, or reject each fix</div>', unsafe_allow_html=True)

    # Case selector
    case_ids = [r["case_id"] for r in results]
    col1, col2 = st.columns([3, 1])
    with col1:
        selected_id = st.selectbox("Select Case", case_ids)
    with col2:
        result = next(r for r in results if r["case_id"] == selected_id)
        review = review_log.get(selected_id, {})
        st.markdown(f"**Review Status:** {review.get('status', 'pending').title()}")

    result = next(r for r in results if r["case_id"] == selected_id)
    case = next(c for _, c in df.iterrows() if c["case_id"] == selected_id)
    diag = result["diagnosis"]
    checker_res = result["checker_result"]
    review = review_log.get(selected_id, {"status": "pending", "reviewer": "", "notes": "", "edited_fix_steps": None})

    st.markdown("---")

    # Left column: Case details & checker
    col_left, col_right = st.columns([1, 1])

    with col_left:
        st.markdown("### Case Details")
        st.markdown(f"**Case ID:** {selected_id}")
        st.markdown(f"**Symptom:** {case['symptom']}")
        st.markdown(f"**Topology:** {case['topology_note']}")
        st.markdown(f"**Concept:** {case['concept_tag']} | **OSI:** {case['osi_layer']} | **Severity:** {case['severity']}")
        st.markdown(f"**Expected Fault:** {case['expected_fault']}")

        st.markdown("### Show Command Outputs")
        st.code(case["show_outputs"], language="text")

        # Deterministic checker results
        st.markdown("### Deterministic Rule Checker")
        if checker_res["status"] == "ERRORS_DETECTED":
            st.warning(f"**{checker_res['finding_count']} finding(s) detected**")
            for fnd in checker_res["findings"]:
                st.markdown(
                    f"<div class='checker-finding'>"
                    f"<strong>[{fnd['rule_id']}]</strong> {fnd['message']}<br>"
                    f"<em>Evidence:</em> {fnd['evidence']}<br>"
                    f"<em>Fix:</em> <code>{fnd['suggested_fix']}</code>"
                    f"</div>",
                    unsafe_allow_html=True,
                )
        else:
            st.info("No deterministic errors detected — relying on AI inference.")

    # Right column: AI Diagnosis & Review
    with col_right:
        st.markdown("### AI Diagnosis")

        if diag:
            conf_color = {"high": "green", "medium": "orange", "low": "red"}.get(diag.get("confidence", "low"), "gray")
            st.markdown(
                f"<div class='diagnosis-box'>"
                f"<strong>Root Cause:</strong> {diag.get('root_cause', 'N/A')}<br><br>"
                f"<strong>Fault Category:</strong> {diag.get('fault_category', 'N/A')}<br>"
                f"<strong>OSI Layer:</strong> {diag.get('osi_layer', 'N/A')}<br>"
                f"<strong>Confidence:</strong> <span style='color:{conf_color}'>{diag.get('confidence', 'N/A')}</span><br>"
                f"<strong>Next Command:</strong> <code>{diag.get('next_command', 'N/A')}</code>"
                f"</div>",
                unsafe_allow_html=True,
            )

            st.markdown("#### Evidence")
            for ev in diag.get("evidence", []):
                st.markdown(f"<div class='evidence-box'>{ev}</div>", unsafe_allow_html=True)

            st.markdown("#### Proposed Fix Steps")
            fix_steps = review.get("edited_fix_steps") or diag.get("fix_steps", [])
            for i, step in enumerate(fix_steps, 1):
                st.markdown(f"<div class='fix-box'>{i}. {step}</div>", unsafe_allow_html=True)

            st.markdown("#### Reasoning")
            st.info(diag.get("reasoning", "N/A"))

            # AI correctness indicator
            if result["ai_correct"]:
                st.success("✅ AI diagnosis matches expected fault")
            else:
                st.error("❌ AI diagnosis does NOT match expected fault — human correction needed")
        else:
            st.error("No diagnosis available for this case.")

        # Human-in-the-Loop review form
        st.markdown("---")
        st.markdown("### Human Review Decision")

        with st.form(key=f"review_{selected_id}"):
            decision = st.radio(
                "Review Decision",
                ["Accept", "Edit", "Reject"],
                index=0 if review.get("status", "pending") == "accepted" else
                      1 if review.get("status") == "edited" else
                      2 if review.get("status") == "rejected" else 0,
            )

            reviewer_name = st.text_input(
                "Reviewer Name",
                value=review.get("reviewer", ""),
                placeholder="Enter your name",
            )

            edited_fix = st.text_area(
                "Edit Fix Steps (if editing)",
                value="\n".join(review.get("edited_fix_steps", [])) if review.get("edited_fix_steps") else "",
                placeholder="Enter corrected fix steps, one per line...\nconfigure terminal\ninterface ...\nno shutdown\nend\nwrite memory",
                height=150,
            )

            review_notes = st.text_area(
                "Review Notes / Correction Reason",
                value=review.get("notes", ""),
                placeholder="Explain why you accept, edit, or reject this diagnosis...",
                height=100,
            )

            submit = st.form_submit_button("Submit Review", type="primary")

            if submit:
                status_map = {"Accept": "accepted", "Edit": "edited", "Reject": "rejected"}
                edited_steps_list = [s.strip() for s in edited_fix.split("\n") if s.strip()] if edited_fix else None

                review_log[selected_id] = {
                    "status": status_map[decision],
                    "reviewer": reviewer_name,
                    "notes": review_notes,
                    "edited_fix_steps": edited_steps_list,
                    "timestamp": datetime.now().isoformat(),
                }
                save_review_log(review_log)
                st.success(f"Review saved: {selected_id} marked as **{status_map[decision]}**")
                st.rerun()


# ──────────────────────────────────────────────────────────────────────────────
# Page: Audit Log
# ──────────────────────────────────────────────────────────────────────────────

elif page == "📝 Audit Log":
    st.markdown('<div class="main-header">Audit Log — Responsible AI Tracking</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Log of reviewer decisions, corrections, and model agreement metrics</div>', unsafe_allow_html=True)

    # Summary metrics
    accepted = sum(1 for v in review_log.values() if v["status"] == "accepted")
    edited = sum(1 for v in review_log.values() if v["status"] == "edited")
    rejected = sum(1 for v in review_log.values() if v["status"] == "rejected")
    pending = sum(1 for v in review_log.values() if v["status"] == "pending")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Accepted", accepted)
    with col2:
        st.metric("Edited", edited)
    with col3:
        st.metric("Rejected", rejected)
    with col4:
        st.metric("Pending", pending)

    st.markdown("---")

    # Correction details for edited/rejected cases
    corrected = {k: v for k, v in review_log.items() if v["status"] in ("edited", "rejected")}
    if corrected:
        st.markdown("### Corrected / Rejected Diagnoses")
        for case_id, rev in sorted(corrected.items()):
            result = next((r for r in results if r["case_id"] == case_id), None)
            if result:
                with st.expander(f"{case_id} — {rev['status'].title()} by {rev.get('reviewer', 'Unknown')} ({rev.get('timestamp', 'N/A')[:19]})"):
                    st.markdown(f"**Symptom:** {result['symptom']}")
                    st.markdown(f"**Expected Fault:** {result['expected_fault']}")
                    st.markdown(f"**AI Root Cause:** {result['diagnosis'].get('root_cause', 'N/A')}")
                    st.markdown(f"**AI Correct:** {'✅ Yes' if result['ai_correct'] else '❌ No'}")
                    st.markdown(f"**Reviewer:** {rev.get('reviewer', 'N/A')}")
                    st.markdown(f"**Notes:** {rev.get('notes', 'N/A')}")
                    if rev.get("edited_fix_steps"):
                        st.markdown("**Edited Fix Steps:**")
                        for i, step in enumerate(rev["edited_fix_steps"], 1):
                            st.markdown(f"{i}. `{step}`")
    else:
        st.info("No corrections logged yet. Review cases in the AI Diagnosis & Review tab to record corrections.")

    # Full log table
    st.markdown("---")
    st.markdown("### Full Review Log")
    log_data = []
    for case_id, rev in sorted(review_log.items()):
        result = next((r for r in results if r["case_id"] == case_id), None)
        log_data.append({
            "Case ID": case_id,
            "Concept": result["concept_tag"] if result else "",
            "AI Correct": "✓" if result and result["ai_correct"] else "✗",
            "Review Status": rev["status"].title(),
            "Reviewer": rev.get("reviewer", ""),
            "Timestamp": rev.get("timestamp", "")[:19] if rev.get("timestamp") else "",
        })
    st.dataframe(pd.DataFrame(log_data), use_container_width=True, hide_index=True)

    # Export button
    st.markdown("---")
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Export Review Log (JSON)"):
            st.download_button(
                "Download review_log.json",
                data=json.dumps(review_log, indent=2),
                file_name="review_log.json",
                mime="application/json",
            )
    with col2:
        if st.button("Export Review Log (CSV)"):
            log_df = pd.DataFrame(log_data)
            st.download_button(
                "Download review_log.csv",
                data=log_df.to_csv(index=False),
                file_name="review_log.csv",
                mime="text/csv",
            )
