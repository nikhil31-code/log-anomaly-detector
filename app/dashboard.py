"""
dashboard.py
────────────
Full-featured Streamlit dashboard for the Log Anomaly Detector.

Features
────────
• Upload your own log file OR use generated sample logs
• Train Isolation Forest with adjustable parameters
• Real-time monitoring mode (polls log file every N seconds)
• Interactive anomaly timeline chart
• Feature importance bar chart
• Anomaly detail table with filtering
• Model comparison (multiple contamination levels)
• Download anomaly report as CSV
• Live metrics: total requests, anomaly rate, top attacker IPs

Run:  streamlit run app/dashboard.py
"""

import os
import sys
import time
import tempfile
import io

import numpy as np
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from datetime import datetime

# Make sure app/ is on path when running from project root
sys.path.insert(0, os.path.dirname(__file__))

from log_parser import load_logs, engineer_features
from detector   import AnomalyDetector, compare_contamination_levels, MODEL_PATH


# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title = "Log Anomaly Detector",
    page_icon  = "🔍",
    layout     = "wide",
    initial_sidebar_state = "expanded",
)

# ── Dark theme CSS injection ──────────────────────────────────────────────────
st.markdown("""
<style>
    .main-header {
        background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
        padding: 2rem; border-radius: 12px; margin-bottom: 1.5rem;
        border: 1px solid #e94560;
    }
    .main-header h1 { color: #e94560; font-size: 2.2rem; margin: 0; }
    .main-header p  { color: #a8b2d8; margin: 0.3rem 0 0; font-size: 1rem; }

    .metric-card {
        background: #16213e; border: 1px solid #0f3460;
        border-radius: 10px; padding: 1rem 1.2rem; text-align: center;
    }
    .metric-card .val  { font-size: 2rem; font-weight: 700; color: #e94560; }
    .metric-card .lbl  { font-size: 0.8rem; color: #a8b2d8; margin-top: 2px; }

    .anomaly-badge {
        background: #e94560; color: white;
        padding: 2px 8px; border-radius: 12px;
        font-size: 0.75rem; font-weight: 600;
    }
    .normal-badge {
        background: #0a9e7a; color: white;
        padding: 2px 8px; border-radius: 12px;
        font-size: 0.75rem; font-weight: 600;
    }
    div[data-testid="stSidebar"] { background: #0d1117; }
    .stButton>button {
        background: #e94560; color: white; border: none;
        border-radius: 8px; font-weight: 600;
    }
    .stButton>button:hover { background: #c73652; }
</style>
""", unsafe_allow_html=True)


# ── Helper: load & cache ──────────────────────────────────────────────────────
@st.cache_data(show_spinner=False)
def cached_load(content_hash: str, content: bytes, filename: str) -> pd.DataFrame:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".log", mode="wb") as f:
        f.write(content)
        tmp_path = f.name
    df = load_logs(tmp_path)
    os.unlink(tmp_path)
    return df


@st.cache_data(show_spinner=False)
def cached_generate(n: int, ratio: float) -> pd.DataFrame:
    """Generate sample logs in memory and return parsed DataFrame."""
    from generate_logs import generate_logs
    tmp = tempfile.mktemp(suffix=".log")
    generate_logs(n, tmp, ratio)
    df = load_logs(tmp)
    os.unlink(tmp)
    return df


def run_detection(raw_df: pd.DataFrame, contamination: float, n_estimators: int):
    """Engineer features, train model, predict. Returns (features, labels, scores, stats)."""
    features = engineer_features(raw_df)
    detector = AnomalyDetector(contamination=contamination, n_estimators=n_estimators)
    stats    = detector.train(features)
    labels, scores = detector.predict(features)
    detector.save()
    return features, labels, scores, stats, detector


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## ⚙️ Configuration")
    st.divider()

    # Data source
    st.markdown("### 📂 Data Source")
    data_source = st.radio(
        "Choose input",
        ["Generate Sample Logs", "Upload Log File"],
        label_visibility="collapsed",
    )

    if data_source == "Generate Sample Logs":
        n_lines      = st.slider("Number of log lines", 1000, 20000, 5000, 500)
        anom_ratio   = st.slider("Injected anomaly ratio", 0.02, 0.20, 0.07, 0.01,
                                  format="%.2f")
        generate_btn = st.button("🔄 Generate Logs", use_container_width=True)
    else:
        uploaded_file = st.file_uploader(
            "Upload .log / .txt file",
            type=["log", "txt", "access"],
        )

    st.divider()

    # Model settings
    st.markdown("### 🧠 Model Settings")
    contamination = st.slider(
        "Contamination (expected anomaly %)",
        0.01, 0.30, 0.05, 0.01, format="%.2f",
        help="Fraction of data expected to be anomalous"
    )
    n_estimators = st.slider(
        "Number of trees",
        50, 500, 200, 50,
        help="More trees = better accuracy but slower"
    )
    st.divider()

    # Real-time monitoring
    st.markdown("### 📡 Real-Time Monitor")
    realtime_on   = st.toggle("Enable live monitoring", value=False)
    refresh_secs  = st.slider("Refresh interval (seconds)", 5, 60, 15,
                               disabled=not realtime_on)

    st.divider()
    st.markdown("### 🔬 Analysis Options")
    show_comparison = st.toggle("Model comparison chart", value=True)
    show_importance = st.toggle("Feature importance",     value=True)
    show_raw_table  = st.toggle("Raw log table",          value=False)


# ── Header ────────────────────────────────────────────────────────────────────
st.markdown("""
<div class="main-header">
    <h1>🔍 Log Anomaly Detector</h1>
    <p>Isolation Forest · Real-time monitoring · Zero-day irregularity detection</p>
</div>
""", unsafe_allow_html=True)


# ── State management ──────────────────────────────────────────────────────────
if "raw_df"   not in st.session_state: st.session_state.raw_df   = None
if "run_done" not in st.session_state: st.session_state.run_done = False
if "results"  not in st.session_state: st.session_state.results  = None


# ── Load data ─────────────────────────────────────────────────────────────────
raw_df = None

if data_source == "Generate Sample Logs":
    if generate_btn or st.session_state.raw_df is None:
        with st.spinner("⚙️ Generating realistic server logs with anomalies..."):
            raw_df = cached_generate(n_lines, anom_ratio)
            st.session_state.raw_df = raw_df
            st.session_state.run_done = False
    else:
        raw_df = st.session_state.raw_df
else:
    if uploaded_file:
        content = uploaded_file.read()
        with st.spinner("📂 Parsing log file..."):
            raw_df = cached_load(str(hash(content)), content, uploaded_file.name)
            st.session_state.raw_df = raw_df
            st.session_state.run_done = False
    elif st.session_state.raw_df is not None:
        raw_df = st.session_state.raw_df


# ── Main area ─────────────────────────────────────────────────────────────────
if raw_df is None:
    st.info("👈 **Choose a data source in the sidebar to get started.**\n\n"
            "Click **Generate Logs** or upload your own `.log` file.")
    st.stop()


# ── Run Detection ─────────────────────────────────────────────────────────────
if not st.session_state.run_done:
    col_run, _ = st.columns([1, 3])
    with col_run:
        run_btn = st.button("🚀 Run Anomaly Detection", use_container_width=True)
    if run_btn:
        with st.spinner("🧠 Training Isolation Forest & detecting anomalies..."):
            features, labels, scores, stats, detector = run_detection(
                raw_df, contamination, n_estimators
            )
            st.session_state.results  = (features, labels, scores, stats, detector)
            st.session_state.run_done = True
        st.rerun()
else:
    features, labels, scores, stats, detector = st.session_state.results

    # ── Auto-refresh for real-time mode ──────────────────────────────────────
    if realtime_on:
        placeholder = st.empty()
        placeholder.success(f"📡 Live monitoring active — refreshing every {refresh_secs}s")
        time.sleep(refresh_secs)
        st.session_state.run_done = False
        st.rerun()


if not st.session_state.run_done:
    st.stop()

features, labels, scores, stats, detector = st.session_state.results


# ── Build result DataFrame ────────────────────────────────────────────────────
result_df = raw_df.copy()
result_df["anomaly_score"] = np.round(scores, 4)
result_df["is_anomaly"]    = labels == -1
result_df["severity"]      = pd.cut(
    scores,
    bins   = [0, 0.5, 0.75, 0.90, 1.01],
    labels = ["Low", "Medium", "High", "Critical"],
)


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 1 — Key Metrics
# ═════════════════════════════════════════════════════════════════════════════
st.markdown("## 📊 Detection Summary")

m1, m2, m3, m4, m5 = st.columns(5)
with m1:
    st.metric("Total Requests",  f"{len(result_df):,}")
with m2:
    n_anom = result_df["is_anomaly"].sum()
    st.metric("Anomalies Detected", f"{n_anom:,}", delta=f"{n_anom/len(result_df)*100:.1f}%", delta_color="inverse")
with m3:
    critical = (result_df["severity"] == "Critical").sum()
    st.metric("Critical Severity", f"{critical:,}", delta_color="inverse")
with m4:
    if "status" in result_df.columns:
        err_rate = (pd.to_numeric(result_df["status"], errors="coerce") >= 500).mean()
        st.metric("5xx Error Rate", f"{err_rate*100:.1f}%", delta_color="inverse")
    else:
        st.metric("Model Trees", f"{n_estimators}")
with m5:
    if "ip" in result_df.columns:
        top_ip_count = result_df[result_df["is_anomaly"]]["ip"].value_counts().iloc[0] if n_anom > 0 else 0
        st.metric("Top Attacker Hits", f"{top_ip_count:,}")
    else:
        st.metric("Anomaly %", f"{n_anom/len(result_df)*100:.2f}%")


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 2 — Timeline
# ═════════════════════════════════════════════════════════════════════════════
st.divider()
st.markdown("## 📈 Anomaly Timeline")

if "timestamp" in result_df.columns:
    from log_parser import _parse_timestamps
    ts = _parse_timestamps(result_df)
    plot_df = result_df.copy()
    plot_df["parsed_ts"] = ts

    plot_df_sorted = plot_df.dropna(subset=["parsed_ts"]).sort_values("parsed_ts")
    plot_df_sorted["minute"] = plot_df_sorted["parsed_ts"].dt.floor("1min")

    agg = plot_df_sorted.groupby("minute").agg(
        total    = ("is_anomaly", "count"),
        anomalies= ("is_anomaly", "sum"),
        avg_score= ("anomaly_score", "mean"),
    ).reset_index()

    fig = make_subplots(rows=2, cols=1, shared_xaxes=True,
                        subplot_titles=("Request Volume (Normal vs Anomaly)", "Average Anomaly Score"),
                        vertical_spacing=0.12)

    fig.add_trace(go.Bar(x=agg["minute"], y=agg["total"] - agg["anomalies"],
                          name="Normal", marker_color="#0a9e7a", opacity=0.7), row=1, col=1)
    fig.add_trace(go.Bar(x=agg["minute"], y=agg["anomalies"],
                          name="Anomaly", marker_color="#e94560"), row=1, col=1)
    fig.add_trace(go.Scatter(x=agg["minute"], y=agg["avg_score"],
                              name="Avg Score", line=dict(color="#f5a623", width=2),
                              fill="tozeroy", fillcolor="rgba(245,166,35,0.1)"), row=2, col=1)

    fig.update_layout(barmode="stack", height=450,
                       paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
                       font=dict(color="#a8b2d8"),
                       legend=dict(bgcolor="#16213e", bordercolor="#0f3460", borderwidth=1))
    fig.update_xaxes(gridcolor="#1e2a3a"); fig.update_yaxes(gridcolor="#1e2a3a")
    st.plotly_chart(fig, use_container_width=True)
else:
    st.info("Timestamp data not available for timeline chart.")


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 3 — Anomaly Score Distribution + Severity Pie
# ═════════════════════════════════════════════════════════════════════════════
st.divider()
st.markdown("## 🎯 Score Analysis")

col_hist, col_pie = st.columns(2)

with col_hist:
    fig_hist = px.histogram(
        result_df, x="anomaly_score", color="is_anomaly",
        color_discrete_map={True: "#e94560", False: "#0a9e7a"},
        nbins=50, title="Anomaly Score Distribution",
        labels={"anomaly_score": "Anomaly Score", "is_anomaly": "Is Anomaly"},
    )
    fig_hist.update_layout(paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
                            font=dict(color="#a8b2d8"))
    st.plotly_chart(fig_hist, use_container_width=True)

with col_pie:
    sev_counts = result_df[result_df["is_anomaly"]]["severity"].value_counts().reset_index()
    sev_counts.columns = ["Severity", "Count"]
    fig_pie = px.pie(
        sev_counts, values="Count", names="Severity",
        title="Anomaly Severity Breakdown",
        color="Severity",
        color_discrete_map={
            "Critical": "#e94560", "High": "#ff6b35",
            "Medium": "#f5a623",   "Low": "#0a9e7a"
        },
    )
    fig_pie.update_layout(paper_bgcolor="#0d1117", font=dict(color="#a8b2d8"))
    st.plotly_chart(fig_pie, use_container_width=True)


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 4 — Feature Importance
# ═════════════════════════════════════════════════════════════════════════════
if show_importance:
    st.divider()
    st.markdown("## 🔬 Feature Importance")
    with st.spinner("Computing feature importance..."):
        fi_df = detector.feature_importance(engineer_features(raw_df))
    fi_df = fi_df.reset_index().rename(columns={"index": "Feature"})
    fig_fi = px.bar(
        fi_df.head(12), x="importance", y="Feature", orientation="h",
        title="Top Features Driving Anomaly Detection",
        color="importance",
        color_continuous_scale=["#0a9e7a", "#f5a623", "#e94560"],
    )
    fig_fi.update_layout(paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
                          font=dict(color="#a8b2d8"), yaxis=dict(autorange="reversed"))
    st.plotly_chart(fig_fi, use_container_width=True)


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 5 — Model Comparison
# ═════════════════════════════════════════════════════════════════════════════
if show_comparison:
    st.divider()
    st.markdown("## 🧪 Model Comparison — Contamination Levels")
    with st.spinner("Running comparison across contamination levels..."):
        feat_for_comp = engineer_features(raw_df)
        comp_df = compare_contamination_levels(feat_for_comp)

    fig_comp = make_subplots(rows=1, cols=2,
                              subplot_titles=("Anomalies Found", "Mean Decision Score"))
    fig_comp.add_trace(go.Bar(x=comp_df["contamination"].astype(str),
                               y=comp_df["anomalies_found"],
                               name="Anomalies", marker_color="#e94560"), row=1, col=1)
    fig_comp.add_trace(go.Scatter(x=comp_df["contamination"].astype(str),
                                   y=comp_df["mean_score"],
                                   name="Mean Score", mode="lines+markers",
                                   line=dict(color="#f5a623", width=2)), row=1, col=2)
    fig_comp.update_layout(height=350, paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
                            font=dict(color="#a8b2d8"))
    st.plotly_chart(fig_comp, use_container_width=True)
    st.dataframe(comp_df, use_container_width=True, hide_index=True)


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 6 — Top Attacker IPs
# ═════════════════════════════════════════════════════════════════════════════
if "ip" in result_df.columns:
    st.divider()
    st.markdown("## 🚨 Top Attacker IPs")
    col_ip, col_path = st.columns(2)
    with col_ip:
        top_ips = (result_df[result_df["is_anomaly"]]
                   .groupby("ip")
                   .agg(anomaly_requests=("is_anomaly","sum"),
                        avg_score=("anomaly_score","mean"))
                   .sort_values("anomaly_requests", ascending=False)
                   .head(10).reset_index())
        fig_ip = px.bar(top_ips, x="anomaly_requests", y="ip", orientation="h",
                         color="avg_score", color_continuous_scale="Reds",
                         title="Most Anomalous IPs")
        fig_ip.update_layout(paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
                               font=dict(color="#a8b2d8"), yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig_ip, use_container_width=True)

    with col_path:
        if "path" in result_df.columns:
            top_paths = (result_df[result_df["is_anomaly"]]["path"]
                         .value_counts().head(10).reset_index())
            top_paths.columns = ["path", "count"]
            fig_path = px.bar(top_paths, x="count", y="path", orientation="h",
                               color="count", color_continuous_scale="Reds",
                               title="Most Targeted Paths")
            fig_path.update_layout(paper_bgcolor="#0d1117", plot_bgcolor="#0d1117",
                                    font=dict(color="#a8b2d8"), yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig_path, use_container_width=True)


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 7 — Anomaly Detail Table
# ═════════════════════════════════════════════════════════════════════════════
st.divider()
st.markdown("## 📋 Anomaly Log Entries")

col_filter1, col_filter2, col_filter3 = st.columns(3)
with col_filter1:
    sev_filter = st.multiselect("Filter by Severity",
                                 ["Critical","High","Medium","Low"],
                                 default=["Critical","High"])
with col_filter2:
    score_thresh = st.slider("Min Anomaly Score", 0.0, 1.0, 0.5, 0.05)
with col_filter3:
    max_rows = st.selectbox("Show rows", [25, 50, 100, 200], index=0)

anom_display = result_df[
    result_df["is_anomaly"] &
    (result_df["anomaly_score"] >= score_thresh) &
    (result_df["severity"].isin(sev_filter))
].nlargest(max_rows, "anomaly_score")

if len(anom_display) > 0:
    display_cols = ["timestamp","ip","method","path","status","size",
                    "anomaly_score","severity"] if "ip" in anom_display.columns else \
                   ["timestamp","level","message","anomaly_score","severity"]
    display_cols = [c for c in display_cols if c in anom_display.columns]
    st.dataframe(
        anom_display[display_cols].style.background_gradient(
            subset=["anomaly_score"], cmap="Reds"
        ),
        use_container_width=True,
        hide_index=True,
    )
else:
    st.info("No anomalies match the current filters.")

# ── Raw table ─────────────────────────────────────────────────────────────────
if show_raw_table:
    with st.expander("📄 Raw Log Data (all entries)"):
        st.dataframe(result_df.head(500), use_container_width=True, hide_index=True)


# ═════════════════════════════════════════════════════════════════════════════
# SECTION 8 — Export
# ═════════════════════════════════════════════════════════════════════════════
st.divider()
st.markdown("## 💾 Export Report")

col_dl1, col_dl2, col_dl3 = st.columns(3)

with col_dl1:
    csv_all = result_df.to_csv(index=False).encode()
    st.download_button("⬇️ Download Full Report (CSV)",
                        data=csv_all, file_name="anomaly_report_full.csv",
                        mime="text/csv", use_container_width=True)

with col_dl2:
    csv_anom = result_df[result_df["is_anomaly"]].to_csv(index=False).encode()
    st.download_button("⬇️ Download Anomalies Only (CSV)",
                        data=csv_anom, file_name="anomaly_report_anomalies.csv",
                        mime="text/csv", use_container_width=True)

with col_dl3:
    summary = {
        "Report Generated":    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Total Log Entries":   len(result_df),
        "Anomalies Detected":  int(result_df["is_anomaly"].sum()),
        "Anomaly Rate (%)":    round(result_df["is_anomaly"].mean() * 100, 2),
        "Contamination Used":  contamination,
        "Trees Used":          n_estimators,
        "Critical Anomalies":  int((result_df["severity"] == "Critical").sum()),
        "High Anomalies":      int((result_df["severity"] == "High").sum()),
    }
    summary_df  = pd.DataFrame(list(summary.items()), columns=["Metric", "Value"])
    summary_csv = summary_df.to_csv(index=False).encode()
    st.download_button("⬇️ Download Summary (CSV)",
                        data=summary_csv, file_name="anomaly_summary.csv",
                        mime="text/csv", use_container_width=True)

# ── Footer ─────────────────────────────────────────────────────────────────────
st.divider()
st.markdown(
    "<p style='text-align:center;color:#4a5568;font-size:0.8rem'>"
    "Log Anomaly Detector · Isolation Forest · Scikit-learn · Streamlit · Docker"
    "</p>",
    unsafe_allow_html=True,
)
