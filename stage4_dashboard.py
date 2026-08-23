#!/usr/bin/env python3
"""
SafeUpgrade - Stage 4: Prioritized Dashboard (v2 - readable & attractive)
=============================================================

Combines Stage 1 (vulnerabilities), Stage 2 (reachability), and
Stage 3 (upgrade-safety) CSV outputs into one sortable, filterable,
plain-language dashboard.

USAGE:
    streamlit run stage4_dashboard.py
    (Assumes stage1_report.csv, stage2_report.csv, stage3_report.csv
    exist in the same directory. Run Stages 1-3 first.)

DESIGN NOTE:
    Merge/priority logic is in plain functions (testable independently
    of Streamlit) at the top. UI/styling code is at the bottom.
"""

import pandas as pd
import streamlit as st

VERDICT_SEVERITY_RANK = {
    "BREAKING": 3,
    "LIKELY BREAKING": 2,
    "UNKNOWN": 1,
    "SAFE": 0,
    "NOT CHECKED": 1,
}

PRIORITY_COLORS = {
    "Critical": "#dc2626",  # red
    "High": "#16a34a",  # green (good news: real risk, easy fix)
    "Medium": "#ea580c",  # orange
    "Low": "#6b7280",  # gray
}

PRIORITY_ICONS = {"Critical": "🔴", "High": "🟢", "Medium": "🟠", "Low": "⚪"}


# ============================================================
# CORE LOGIC (no Streamlit dependency - independently testable)
# ============================================================


def aggregate_upgrade_verdict(stage3_df: pd.DataFrame) -> dict:
    """Collapse per-function Stage 3 verdicts into one verdict per package (worst case wins)."""
    if stage3_df.empty:
        return {}
    package_verdicts = {}
    for package, group in stage3_df.groupby("package"):
        worst_row = group.loc[group["verdict"].map(VERDICT_SEVERITY_RANK).idxmax()]
        package_verdicts[package] = {
            "upgrade_verdict": worst_row["verdict"],
            "upgrade_reason": worst_row["reason"],
        }
    return package_verdicts


def recommend_action(reachable, upgrade_verdict: str) -> str:
    is_reachable = str(reachable).strip().lower() == "true"
    if not is_reachable:
        return "Deprioritize - not reachable in your code"
    if upgrade_verdict == "SAFE":
        return "Upgrade now - no breaking changes detected"
    if upgrade_verdict in ("BREAKING", "LIKELY BREAKING"):
        return "Reachable, but upgrade may break your code - review before upgrading"
    return "Reachable - upgrade safety not yet checked for this package"


def compute_priority(reachable, upgrade_verdict: str) -> str:
    is_reachable = str(reachable).strip().lower() == "true"
    if not is_reachable:
        return "Low"
    if upgrade_verdict == "SAFE":
        return "High"
    if upgrade_verdict in ("BREAKING", "LIKELY BREAKING"):
        return "Critical"
    return "Medium"


PRIORITY_SORT_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def build_combined_report(
    stage2_df: pd.DataFrame, stage3_df: pd.DataFrame
) -> pd.DataFrame:
    package_verdicts = aggregate_upgrade_verdict(stage3_df)
    combined = stage2_df.copy()
    combined["upgrade_verdict"] = combined["package"].map(
        lambda p: package_verdicts.get(p, {}).get("upgrade_verdict", "NOT CHECKED")
    )
    combined["recommended_action"] = combined.apply(
        lambda row: recommend_action(row["reachable"], row["upgrade_verdict"]), axis=1
    )
    combined["priority"] = combined.apply(
        lambda row: compute_priority(row["reachable"], row["upgrade_verdict"]), axis=1
    )
    combined["_sort_key"] = combined["priority"].map(PRIORITY_SORT_ORDER)
    combined = combined.sort_values("_sort_key").drop(columns=["_sort_key"])
    return combined


def load_reports(stage1_path: str, stage2_path: str, stage3_path: str):
    stage1_df = pd.read_csv(stage1_path)
    stage2_df = pd.read_csv(stage2_path)
    try:
        stage3_df = pd.read_csv(stage3_path)
    except FileNotFoundError:
        stage3_df = pd.DataFrame(columns=["package", "function", "verdict", "reason"])
    return stage1_df, stage2_df, stage3_df


# ============================================================
# UI
# ============================================================

CUSTOM_CSS = """
<style>
.hero {
    background: linear-gradient(135deg, #1e3a5f 0%, #0f2942 100%);
    padding: 2rem 2.5rem;
    border-radius: 16px;
    color: white;
    margin-bottom: 1.5rem;
}
.hero h1 { margin: 0; font-size: 2.2rem; }
.hero p { margin: 0.5rem 0 0 0; opacity: 0.85; font-size: 1.05rem; }

.step-card {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-left: 5px solid #2563eb;
    border-radius: 10px;
    padding: 1rem 1.2rem;
    height: 100%;
}
.step-card h4 { margin: 0 0 0.4rem 0; color: #1e3a5f; }
.step-card p { margin: 0; font-size: 0.88rem; color: #475569; }

.metric-card {
    background: white;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    padding: 1rem;
    text-align: center;
    color: #334155 !important;
}
.metric-card h2 {
    color: #0f172a !important;
    margin: 0 0 0.3rem 0;
    font-size: 2rem;
}
.metric-card * { color: inherit; }

.badge {
    display: inline-block;
    padding: 3px 12px;
    border-radius: 20px;
    color: white;
    font-weight: 600;
    font-size: 0.85rem;
}
</style>
"""


def priority_badge_html(priority: str) -> str:
    color = PRIORITY_COLORS.get(priority, "#6b7280")
    icon = PRIORITY_ICONS.get(priority, "")
    return f'<span class="badge" style="background:{color}">{icon} {priority}</span>'


def main():
    st.set_page_config(
        page_title="SafeUpgrade Dashboard", layout="wide", page_icon="🛡️"
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

    # ---------- HERO HEADER ----------
    st.markdown(
        """
    <div class="hero">
        <h1>🛡️ SafeUpgrade</h1>
        <p>Reachability-aware vulnerability prioritization for open-source dependencies.
        We don't just tell you what's vulnerable — we tell you what's <b>actually at risk in your code</b>,
        and whether it's <b>safe to fix</b>.</p>
    </div>
    """,
        unsafe_allow_html=True,
    )

    # ---------- PLAIN-LANGUAGE "WHAT IS HAPPENING" WALKTHROUGH ----------
    with st.expander(
        "📖 New here? Click to see what this tool actually does (plain English)",
        expanded=True,
    ):
        st.markdown("""
        Most security scanners just check: *"is this package version old and vulnerable?"*
        That alone causes a flood of false alarms, because being **vulnerable** doesn't mean
        you're actually **at risk** — you might not even use the broken part of the package.

        SafeUpgrade answers a more useful question, in 4 steps:
        """)
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            st.markdown(
                """<div class="step-card"><h4>1️⃣ Find</h4>
            <p>Scan your dependencies against public vulnerability databases (OSV.dev) to find every
            known security issue.</p></div>""",
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """<div class="step-card"><h4>2️⃣ Filter</h4>
            <p>Check your <i>actual source code</i> - does it really call the vulnerable part of the
            package, or is it just sitting installed and unused?</p></div>""",
                unsafe_allow_html=True,
            )
        with c3:
            st.markdown(
                """<div class="step-card"><h4>3️⃣ Check</h4>
            <p>For real risks, check if upgrading to the fixed version might <i>break</i> your code,
            by comparing the old and new versions' code structure.</p></div>""",
                unsafe_allow_html=True,
            )
        with c4:
            st.markdown(
                """<div class="step-card"><h4>4️⃣ Prioritize</h4>
            <p>Combine all of this into one ranked list: fix the real, easy risks first; review the
            risky-but-tricky ones; ignore the noise.</p></div>""",
                unsafe_allow_html=True,
            )

        st.info(
            "💡 **In short:** a vulnerability only matters here if (a) your code actually uses it, "
            "and (b) we tell you honestly whether the fix is safe or needs your attention."
        )

    # ---------- LOAD DATA (each stage independently, so partial runs still display) ----------
    stage1_df = stage2_df = stage3_df = None
    try:
        stage1_df = pd.read_csv("stage1_report.csv")
    except FileNotFoundError:
        pass
    try:
        stage2_df = pd.read_csv("stage2_report.csv")
    except FileNotFoundError:
        pass
    try:
        stage3_df = pd.read_csv("stage3_report.csv")
    except FileNotFoundError:
        pass

    if stage1_df is None:
        st.error("⚠️ No stage1_report.csv found. Run Stage 1 first.")
        return

    tab_combined, tab1, tab2, tab3 = st.tabs(
        [
            "🏠 Combined Priority View",
            "1️⃣ Stage 1: Vulnerabilities Found",
            "2️⃣ Stage 2: Reachability",
            "3️⃣ Stage 3: Upgrade Safety",
        ]
    )

    # ================= TAB 1: Stage 1 alone =================
    with tab1:
        st.subheader("What was found: known vulnerabilities in your dependencies")
        st.caption(
            "This is the raw scan — every known security issue OSV.dev has on record for your "
            "installed package versions, before checking whether any of it actually affects you."
        )
        st.metric("Total known vulnerabilities found", len(stage1_df))
        display = stage1_df.rename(
            columns={
                "package": "Package",
                "version": "Version",
                "vuln_id": "Vulnerability ID",
                "severity": "Severity",
                "summary": "Description",
            }
        )
        cols_to_show = [
            c
            for c in [
                "Package",
                "Version",
                "Vulnerability ID",
                "Severity",
                "Description",
            ]
            if c in display.columns
        ]
        st.dataframe(display[cols_to_show], use_container_width=True, hide_index=True)

    # ================= TAB 2: Stage 2 alone =================
    with tab2:
        if stage2_df is None:
            st.warning(
                "Stage 2 hasn't been run yet. Run `stage2_reachability.py` or `run_pipeline.py` first."
            )
        else:
            st.subheader("What actually affects you: reachability check")
            st.caption(
                "For each vulnerability above, does YOUR code actually call the broken part of the "
                "package? If not, it's just installed and harmless to you right now."
            )
            reachable_n = (
                stage2_df["reachable"].astype(str).str.lower() == "true"
            ).sum()
            c1, c2 = st.columns(2)
            c1.metric("Actually reachable (real risk)", reachable_n)
            c2.metric(
                "Not reachable (safe to ignore for now)", len(stage2_df) - reachable_n
            )

            def highlight_reachable(val):
                return (
                    "background-color: #fecaca; font-weight:600;"
                    if str(val).lower() == "true"
                    else "background-color: #dcfce7;"
                )

            display = stage2_df.rename(
                columns={
                    "package": "Package",
                    "vuln_id": "Vulnerability ID",
                    "reachable": "Reachable?",
                    "reachability_reason": "Why",
                }
            )
            cols_to_show = [
                c
                for c in ["Package", "Vulnerability ID", "Reachable?", "Why"]
                if c in display.columns
            ]
            styled = display[cols_to_show].style.map(
                highlight_reachable, subset=["Reachable?"]
            )
            st.dataframe(styled, use_container_width=True, hide_index=True)

    # ================= TAB 3: Stage 3 alone =================
    with tab3:
        if stage3_df is None or stage3_df.empty:
            st.warning(
                "Stage 3 hasn't been run yet, or no reachable packages needed checking. "
                "Run `stage3_upgrade_safety.py` or `run_pipeline.py` first."
            )
        else:
            st.subheader("Is the fix safe? Upgrade-safety check")
            st.caption(
                "For each function your code actually uses from a vulnerable package, does the "
                "fixed version keep that function working the same way, or could upgrading break it?"
            )
            verdict_counts = stage3_df["verdict"].value_counts()
            cols = st.columns(len(verdict_counts))
            for col, (verdict, count) in zip(cols, verdict_counts.items()):
                col.metric(verdict, count)

            def highlight_verdict(val):
                colors = {
                    "SAFE": "#dcfce7",
                    "BREAKING": "#fecaca",
                    "LIKELY BREAKING": "#fed7aa",
                    "UNKNOWN": "#e5e7eb",
                }
                return (
                    f"background-color: {colors.get(val, '#ffffff')}; font-weight:600;"
                )

            display = stage3_df.rename(
                columns={
                    "package": "Package",
                    "function": "Function Used",
                    "verdict": "Verdict",
                    "reason": "Why",
                }
            )
            styled = display.style.map(highlight_verdict, subset=["Verdict"])
            st.dataframe(styled, use_container_width=True, hide_index=True)

    # ================= TAB 0: Combined view (original dashboard) =================
    with tab_combined:
        if stage2_df is None:
            st.warning(
                "Combined view needs Stage 2 to have run. Showing Stage 1 results only in the tab above for now."
            )
            return

        combined = build_combined_report(
            stage2_df,
            (
                stage3_df
                if stage3_df is not None
                else pd.DataFrame(columns=["package", "function", "verdict", "reason"])
            ),
        )

        # ---------- METRICS ----------
        st.subheader("📊 At a glance")
        m1, m2, m3, m4 = st.columns(4)
        total = len(combined)
        reachable_count = (
            combined["reachable"].astype(str).str.lower() == "true"
        ).sum()
        critical_count = (combined["priority"] == "Critical").sum()
        high_count = (combined["priority"] == "High").sum()

        with m1:
            st.markdown(
                f'<div class="metric-card"><h2>{total}</h2>Total findings</div>',
                unsafe_allow_html=True,
            )
        with m2:
            st.markdown(
                f'<div class="metric-card"><h2>{reachable_count}</h2>Actually reachable</div>',
                unsafe_allow_html=True,
            )
        with m3:
            st.markdown(
                f'<div class="metric-card"><h2 style="color:#dc2626">{critical_count}</h2>🔴 Critical - review first</div>',
                unsafe_allow_html=True,
            )
        with m4:
            st.markdown(
                f'<div class="metric-card"><h2 style="color:#16a34a">{high_count}</h2>🟢 Safe quick fixes</div>',
                unsafe_allow_html=True,
            )

        st.write("")
        st.caption(
            f"Out of {total} known vulnerabilities, only **{reachable_count}** are actually reachable "
            f"from your code — the rest can be safely ignored for now."
        )

        st.divider()

        # ---------- FILTERS ----------
        st.subheader("🔍 Filter results")
        f1, f2, f3 = st.columns(3)
        with f1:
            priority_filter = st.multiselect(
                "Priority level",
                options=["Critical", "High", "Medium", "Low"],
                default=["Critical", "High", "Medium", "Low"],
            )
        with f2:
            reachable_options = combined["reachable"].astype(str).unique().tolist()
            reachable_filter = st.multiselect(
                "Reachable?", options=reachable_options, default=reachable_options
            )
        with f3:
            package_filter = st.multiselect(
                "Package",
                options=sorted(combined["package"].unique().tolist()),
                default=sorted(combined["package"].unique().tolist()),
            )

        filtered = combined[
            combined["priority"].isin(priority_filter)
            & combined["reachable"].astype(str).isin(reachable_filter)
            & combined["package"].isin(package_filter)
        ].copy()

        # ---------- RESULTS TABLE (color-coded) ----------
        st.subheader(f"📋 Prioritized findings ({len(filtered)})")

        if filtered.empty:
            st.warning("No results match your filters.")
        else:
            display_df = filtered[
                [
                    "priority",
                    "package",
                    "version",
                    "vuln_id",
                    "severity",
                    "reachable",
                    "upgrade_verdict",
                    "recommended_action",
                ]
            ].rename(
                columns={
                    "priority": "Priority",
                    "package": "Package",
                    "version": "Version",
                    "vuln_id": "Vulnerability",
                    "severity": "Severity",
                    "reachable": "Reachable?",
                    "upgrade_verdict": "Upgrade Safety",
                    "recommended_action": "What to do",
                }
            )

            def color_priority(val):
                color = PRIORITY_COLORS.get(val, "#6b7280")
                return f"background-color: {color}22; color: {color}; font-weight: 600;"

            def color_reachable(val):
                return (
                    "color: #dc2626; font-weight: 600;"
                    if str(val).lower() == "true"
                    else "color: #6b7280;"
                )

            styled = display_df.style.map(color_priority, subset=["Priority"]).map(
                color_reachable, subset=["Reachable?"]
            )

            st.dataframe(
                styled,
                use_container_width=True,
                hide_index=True,
                height=min(50 + 35 * len(filtered), 500),
            )

        # ---------- GLOSSARY ----------
        with st.expander("❓ What do these columns mean?"):
            st.markdown("""
            - **Priority** — 🔴 Critical (real risk, tricky fix — needs your judgment) · 🟢 High (real risk,
              easy safe fix — do this first) · 🟠 Medium (real risk, upgrade safety not yet checked) ·
              ⚪ Low (not actually reachable — safe to ignore for now)
            - **Reachable?** — does your own code actually call the vulnerable part of this package?
              If `False`, the package is installed but that vulnerable function is never used.
            - **Upgrade Safety** — after comparing old vs. new versions' code structure: `SAFE` (no
              breaking changes found), `BREAKING`/`LIKELY BREAKING` (upgrading may crash your code),
              `NOT CHECKED` (Stage 3 hasn't analyzed this package yet).
            - **Severity** — how dangerous this vulnerability is *in general*, per public security
              databases (CVSS score or a qualitative rating) — independent of whether it affects you.
            """)

    st.divider()
    st.caption(
        "SafeUpgrade — built for SDG 9 (Industry, Innovation & Infrastructure): "
        "making enterprise-grade dependency security accessible to smaller teams."
    )


if __name__ == "__main__":
    main()
