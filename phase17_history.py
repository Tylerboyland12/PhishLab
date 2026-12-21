import streamlit as st
import pandas as pd
import plotly.express as px
from phase17_db import get_scans, delete_multiple_scans, clear_scan_history


def render_history():
    st.header("Scan history")
    if "delete_message" in st.session_state:
        st.success(st.session_state.pop("delete_message"))
    scans = get_scans()

    if scans:

        columns = [
            "Scan ID",
            "Date & Time",
            "Risk Score",
            "Risk Level",
            "Keywords",
            "Links",
            "Suspicious Files",
            "Sender Score",
            "URL Score",
            "Authentication Score", "ML Result", "Final Decision", "Detection Method"
        ]

        df = pd.DataFrame(scans, columns=columns)

        st.caption("Risk levels and scores use rules only. Summary cards and charts cover all hybrid scans.")
        for card, name in zip(st.columns(4), ["Both", "Rules only", "ML only", "Neither"]):
            card.metric(name, int((df["Detection Method"] == name).sum()))
        unavailable = int((df["ML Result"] == "Unavailable").sum())
        if unavailable:
            st.warning(f"{unavailable} scans lacked ML results and are outside the four comparison counts.")

        total_scans = len(df)

        critical_scans = len(df[df["Risk Level"] == "CRITICAL"])

        high_scans = len(df[df["Risk Level"] == "HIGH"])

        medium_scans = len(df[df["Risk Level"] == "MEDIUM"])

        low_scans = len(df[df["Risk Level"] == "LOW"])

        stat1, stat2, stat3, stat4, stat5 = st.columns(5)

        stat1.metric("Total Scans", total_scans)

        stat2.metric("🔴 Critical", critical_scans)

        stat3.metric("🟠 High", high_scans)

        stat4.metric("🟡 Medium", medium_scans)

        stat5.metric("🟢 Low", low_scans)
        average_risk = df["Risk Score"].mean()
        highest_risk = df["Risk Score"].max()
        total_links = df["Links"].sum()
        total_files = df["Suspicious Files"].sum()

        stat6, stat7, stat8, stat9 = st.columns(4)

        stat6.metric(
            "📊 Average Risk Score",
            f"{average_risk:.1f}/100"
        )

        stat7.metric(
            "⚠️ Highest Risk Score",
            f"{highest_risk}/100"
        )

        stat8.metric(
            "🔗 Total Links Detected",
            int(total_links)
        )

        stat9.metric(
            "📁 Suspicious File Mentions",
            int(total_files)
        )
        st.divider()
        chart1, chart2 = st.columns(2)

        chart1.subheader("📊 Risk Distribution")

        risk_data = pd.DataFrame({
            "Risk Level": [
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW"
            ],
            "Scans": [
                critical_scans,
                high_scans,
                medium_scans,
                low_scans
            ]
        })

        fig = px.pie(
            risk_data,
            names="Risk Level",
            values="Scans",
            hole=0.60,
            color="Risk Level",
            color_discrete_map={
                "CRITICAL": "#EF4444",
                "HIGH": "#F97316",
                "MEDIUM": "#EAB308",
                "LOW": "#22C55E"
            }
        )

        fig.update_traces(
            textposition="inside",
            textinfo="percent+label",
            sort=False
        )

        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="white",
            height=400,
            margin=dict(t=20, b=20, l=20, r=20),
            annotations=[
                dict(
                    text=f"<b>{total_scans}</b><br>Scans",
                    x=0.5,
                    y=0.5,
                    font_size=22,
                    showarrow=False
                )
            ]
        )

        chart1.plotly_chart(fig, width="stretch")

    
        chart2.subheader("📈 Risk Score Timeline")

        timeline_df = df.sort_values("Scan ID").copy()

        timeline_fig = px.line(
            timeline_df,
            x="Scan ID",
            y="Risk Score",
            markers=True,
            hover_data=[
                "Date & Time",
                "Risk Level",
                "Keywords",
                "Links",
                "Suspicious Files"
            ]
        )

        timeline_fig.update_traces(
            line=dict(
                color="#38BDF8",
                width=3
            ),
            marker=dict(
                size=10,
                color="#38BDF8"
            )
        )

        timeline_fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="white",
            height=400,
            xaxis_title="Scan ID",
            yaxis_title="Risk Score",
            margin=dict(t=30, b=30, l=20, r=20)
        )

        timeline_fig.update_yaxes(
            range=[0, 100],
            gridcolor="#334155"
        )

        timeline_fig.update_xaxes(
            tickmode="linear",
            tick0=1,
            dtick=1,
            gridcolor="#334155",
            autorange=True
        )

        chart2.plotly_chart(timeline_fig, width="stretch")

        st.subheader("Filter scans")

        def reset_filters():
            st.session_state["decision_filter"] = "ALL"
            st.session_state["risk_filter"] = "ALL"
            st.session_state["score_filter"] = (0, 100)
            st.session_state["id_filter"] = ""

        selected_decision = st.selectbox("Final Decision", ["ALL", "Review recommended", "No flag", "Incomplete"], key="decision_filter")
        filter1, filter2, filter3 = st.columns(3)

        selected_risk = filter1.selectbox(
            "Risk Level",
            ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
            key="risk_filter"
        )

        score_range = filter2.slider(
            "Risk Score Range",
            min_value=0,
            max_value=100,
            value=(0, 100),
            key="score_filter"
        )

        search_id = filter3.text_input(
            "Search Scan ID",
            placeholder="Enter Scan ID",
            key="id_filter"
        )

        st.button(
            "🔄 Reset Filters",
            on_click=reset_filters,
            width="stretch"
        )

        filtered_df = df.copy()
        if selected_decision != "ALL":
            filtered_df = filtered_df[filtered_df["Final Decision"] == selected_decision]

        if selected_risk != "ALL":
            filtered_df = filtered_df[
                filtered_df["Risk Level"] == selected_risk
            ]

        filtered_df = filtered_df[
            filtered_df["Risk Score"].between(
                score_range[0],
                score_range[1]
            )
        ]

        if search_id.strip():
            filtered_df = filtered_df[
                filtered_df["Scan ID"].astype(str)
                == search_id.strip()
            ]

        st.caption(
            f"Showing {len(filtered_df)} of {len(df)} scans"
        )

        if not filtered_df.empty:
            st.dataframe(
                filtered_df,
                width="stretch",
                hide_index=True
            )

            csv_data = filtered_df.to_csv(
                index=False
            ).encode("utf-8-sig")

            st.download_button(
                label="📥 Export Scan History (CSV)",
                data=csv_data,
                file_name="PhishLab_Scan_History.csv",
                mime="text/csv",
                width="stretch",
                key="export_scan_history"
            )
            st.divider()

            st.subheader("🗑️ Delete Selected Scans")

            selected_scans = st.multiselect(
                "Select Scan IDs to Delete",
                options=filtered_df["Scan ID"].tolist(),
                placeholder="Choose one or more scans",
                key="bulk_scan_selection"
            )

            if selected_scans:
                st.warning(
                    f"You have selected {len(selected_scans)} "
                    "scan(s) for permanent deletion."
                )

                st.dataframe(
                    filtered_df[
                        filtered_df["Scan ID"].isin(selected_scans)
                    ],
                    width="stretch",
                    hide_index=True
                )

                confirm_delete = st.checkbox(
                    "I understand that this action cannot be undone.",
                    key=f"confirm_bulk_{tuple(sorted(selected_scans))}"
                )

                if st.button(
                    "🗑️ Delete Selected Scans",
                    disabled=not confirm_delete,
                    width="stretch",
                    type="primary"
                ):
                    deleted_count = delete_multiple_scans(
                        [int(scan_id) for scan_id in selected_scans]
                    )

                    st.session_state["delete_message"] = (
                        f"{deleted_count} scan(s) deleted successfully!"
                    )

                    st.rerun()
        else:
            st.info("No scans match your search criteria.")

    else:
        st.info("No previous scans found.")
    if scans:
        st.divider()

        with st.expander("⚠️ Clear All Scan History"):

            st.error(
                f"WARNING: This will permanently delete "
                f"all {len(scans)} saved scans, including "
                "records hidden by filters. "
                "This action cannot be undone."
            )

            delete_text = st.text_input(
                "Type DELETE to confirm",
                placeholder="DELETE",
                key="clear_history_text"
            )

            confirm_clear = st.checkbox(
                "I understand that all scan history "
                "will be permanently deleted.",
                key="confirm_clear_history"
            )

            if st.button(
                "🗑️ Permanently Delete All History",
                type="primary",
                width="stretch",
                disabled=not (
                    delete_text == "DELETE" and confirm_clear
                )
            ):
                deleted_count = clear_scan_history()

                st.session_state["delete_message"] = (
                    f"Successfully deleted {deleted_count} scans."
                )

                st.rerun()
