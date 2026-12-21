import phishlab_ai_v23 as ai
from copy import deepcopy
from phase17_history import render_history
from phase17_db import create_database, save_scan
from html import escape
import streamlit as st
from datetime import datetime
from analyzer_v26 import analyze_email
from pathlib import Path
import joblib

MODEL = Path(__file__).with_name("phase13b_model.joblib")

@st.cache_resource(show_spinner="Loading Phase 13B classifier...")
def load_model(modified):
    # Only load the locally trained artifact.
    model = joblib.load(MODEL)
    if list(model.classes_) != [0, 1]:
        raise ValueError("Unexpected labels")
    return model

st.set_page_config(
    page_title="PhishLab · Email review",
    page_icon="🛡️",
    layout="wide"
)
create_database()
st.markdown("""
<style>
.block-container{max-width:1180px;padding-top:4rem}
.pl-brand{display:flex;align-items:center;gap:14px;background:linear-gradient(115deg,#0b172d,#133554);
border:1px solid #295373;border-radius:16px;padding:22px 24px;color:#f4f9ff}
.pl-brand strong{font-size:26px;letter-spacing:-1px}
.pl-brand small{display:block;color:#bddeef;font-size:14px}
.pl-brand span{margin-left:auto;color:#70e5d4;font:600 12px monospace;letter-spacing:1px}
[data-testid="stMetric"]{border:1px solid #7a98ae55;border-radius:12px;padding:12px 16px}
[data-testid="stMetricValue"]{font-size:1.45rem}
[data-testid="stTabs"] button[role=tab]{padding:8px 14px}
.stButton button[kind=primary]{background:#096b75;color:white;border-color:#096b75}
@media(max-width:600px){.pl-brand span{display:none}.pl-brand{padding:16px}}
</style>
<div class="pl-brand"><svg width="42" height="48" viewBox="0 0 42 48" aria-hidden="true">
<path d="M21 3L39 10V22Q39 36 21 45Q3 36 3 22V10Z" fill="#164c62" stroke="#64e7d3" stroke-width="2"/>
<path d="M11 16H31V30H11ZM11 16L21 24L31 16" fill="none" stroke="#ecfeff" stroke-width="2"/>
</svg><div><strong>PhishLab</strong><small>Email security workspace</small></div><span>PHASE 17</span></div>
""",unsafe_allow_html=True)
review, history = st.tabs(["Email review", "Scan history"])


def clear_email():
    st.session_state["email_input"] = ""
    st.session_state["sender_input"] = ""
    st.session_state["header_input"] = ""
    st.session_state["subject_input"] = ""


def render_review():
    st.subheader("Analyze an email")
    st.caption("Remove sensitive details before pasting. Local checks run first. AI analysis is optional.")
    left, right = st.columns(2)
    subject = left.text_input("Subject (optional)", key="subject_input")
    sender = right.text_input("Sender address", placeholder="name@company.example", key="sender_input")
    email = st.text_area("Message", height=165, placeholder="Paste the email body here", key="email_input")
    with st.expander("Email headers (optional)"):

        headers = st.text_area(
            "Paste email headers below (Optional):",
            height=200,
            key="header_input"
        )
    button1, button2 = st.columns([3,1])

    analyze_button = button1.button(
        "Analyze email", type="primary",
        width="stretch"
    )

    button2.button(
        "Clear",
        on_click=clear_email,
        width="stretch"
    )


    inputs = (subject, email, sender, headers)
    state = st.session_state
    if analyze_button or state.get("scan_inputs") != inputs:
        for key in ("scan_inputs", "snapshot", "explanation"):
            state.pop(key, None)

    if analyze_button or "snapshot" in state:

        if not email.strip():
            st.warning("Please enter an email first.")

        else:

            message = subject + "\n" + email
            if analyze_button:
                result = analyze_email(message, sender, headers)
            else:
                result, flag, now = deepcopy(state["snapshot"])
            risk_score = result["risk_score"]
            risk_level = result["risk_level"]
            detected_keywords = result["detected_keywords"]
            keyword_score = result["keyword_score"]
            sender_domain = result["sender_domain"]
            sender_warnings = result["sender_warnings"]
            sender_score = result["sender_score"]
            auth_results = result["auth_results"]
            auth_score = result["auth_score"]
            links = result["links"]
            shortened_links = result["shortened_links"]
            ip_links = result["ip_links"]
            url_score = result["url_score"]
            suspicious_files = result["suspicious_files"]
            file_score = result["file_score"]
            recommendations = result["recommendations"]

            st.divider()

            if analyze_button:
                try:
                    flag = bool(load_model(MODEL.stat().st_mtime_ns).predict([message])[0])
                except Exception as error:
                    flag = None
                    st.warning("Phase 13B model unavailable. Only rules ran. Check phase13b_model.joblib and your Python environment.")
                now = datetime.now()
                state["snapshot"] = deepcopy((result, flag, now))
                state["scan_inputs"] = inputs
            ml_label = "Unavailable" if flag is None else ("Flagged" if flag else "No flag")
            rule_flag = risk_score >= 30
            decision = "Review recommended" if rule_flag or flag else ("Incomplete" if flag is None else "No flag")
            summary = f"{decision} | V2.6 rules: {'Flagged' if rule_flag else 'No flag'} | ML: {ml_label}"
            if rule_flag or flag:
                recommendations.insert(0, "Verify the request independently before taking action.")
            st.header(decision)
            if flag is None:
                st.warning("The classifier is unavailable. Only the rules ran.")
            if rule_flag and flag:
                st.warning("Both the rules and the machine learning classifier flagged this email.")
            elif rule_flag:
                st.warning("The rule score reached the review threshold of 30.")
            elif flag:
                st.warning("The classifier flagged the subject or message. The rule score is below 30.")
            elif flag is not None:
                st.info("Neither check triggered review. This does not guarantee safety.")
            for reason in result["url_reasons"]:
                st.text(reason)

            if flag is None:
                method = "Rules flagged (ML unavailable)" if rule_flag else "ML unavailable"
            elif rule_flag:
                method = "Both" if flag else "Rules only"
            else:
                method = "ML only" if flag else "Neither"
            for col, (label, value) in zip(st.columns(4), [
                ("Rule score", f"{risk_score}/100"), ("Rule risk", risk_level),
                ("ML detection", ml_label), ("Links found", len(links))]):
                col.metric(label, value)
            st.caption("Only V2.6 rules contribute points. The Phase 13B classifier can trigger review independently.")
            if result["direct_request"]:
                st.warning("An urgent request for a password or code triggers review. Verify through a trusted channel.")
            with st.container(border=True):
                st.subheader("Payment and credential checks · Preview")
                st.caption("Experimental 15G checks. These findings do not change your score, decision or scan history.")
                try:
                    from phase15g import evaluate
                    preview_hits = sorted(evaluate(message))
                except Exception:
                    preview_text = "Preview unavailable. Check phase15e.py, phase15f.py and phase15g.py."
                    st.warning(preview_text)
                else:
                    if preview_hits:
                        guidance = {
                            "payment with secrecy, bypass or account change": "Confirm payment changes with the approver using a known number.",
                            "gift card details requested": "Keep card numbers and PINs private. Verify the request using a known phone number.",
                            "credential or code requested": "Keep passwords and login codes private."
                        }
                        preview_text = "\n".join(hit.capitalize() + ". " + guidance.get(hit, "") for hit in preview_hits)
                        st.warning(preview_text)
                    else:
                        preview_text = "No additional pattern matched. This does not establish safety."
                        st.caption(preview_text)

            st.subheader("What to do next")

            if recommendations:

                for number, action in enumerate(recommendations, start=1):

                    if risk_level in ["CRITICAL", "HIGH"]:
                        st.error(f"{number}. {action}")

                    else:
                        st.warning(f"{number}. {action}")

            else:
                recommendations.append(
                    "No specific recommendations generated. "
                    "Remain cautious with unexpected emails."
                )

                st.info(recommendations[0])

            recommendation = "\n".join(
                f"{number}. {action}"
                for number, action in enumerate(recommendations, start=1)
            )


            with st.expander("📊 Risk Score Breakdown"):

                score_breakdown = {
                    "Suspicious Keywords": keyword_score,
                    "Urgent credential request (minimum 30)": result["review_points"],
                    "Sender Analysis": sender_score,
                    "URL Analysis": url_score,
                    "Suspicious Files": file_score,
                    "Email Authentication": auth_score
                }

                for category, points in score_breakdown.items():

                    col1, col2 = st.columns([4, 1])

                    col1.write(category)
                    col2.write(f"**{points} points**")

                    if points >= 30:
                        bar_color = "#EF4444"

                    elif points >= 20:
                        bar_color = "#F97316"

                    elif points >= 10:
                        bar_color = "#EAB308"

                    else:
                        bar_color = "#22C55E"

                    st.markdown(f"""
                    <div style="
                        background-color: #334155;
                        border-radius: 10px;
                        height: 10px;
                        overflow: hidden;
                    ">
                        <div style="
                            width: {min(points, 100)}%;
                            background-color: {bar_color};
                            height: 100%;
                            border-radius: 10px;
                            transition: width 0.5s ease;
                        "></div>
                    </div>
                    """, unsafe_allow_html=True)

                st.divider()

                raw_score = sum(score_breakdown.values())

                st.write(f"**Raw Total: {raw_score} points**")

                st.write(f"**Final Rule Score: {risk_score}/100**")

                st.caption(
                    "The final risk score is capped at 100."
                )
            st.subheader("Evidence")
            identity, wording, artifacts = st.tabs(["Sender & headers", "Wording", "Links & files"])
            with identity:
                st.subheader("Sender Analysis")

                if sender.strip():

                    st.text(f"Sender Email: {sender}")

                    if sender_domain:
                        st.text(f"Sender Domain: {sender_domain}")

                    if sender_warnings:
                        for warning in sender_warnings:
                            st.warning(warning)
                    else:
                        st.info("No suspicious domain keywords detected.")

                else:
                    st.info("No sender email address provided.")
                st.subheader("Email Authentication Analysis")

                if headers.strip():

                    auth_columns = st.columns(3)

                    for index, (protocol, results) in enumerate(auth_results.items()):

                        with auth_columns[index]:

                            st.markdown(f"### {protocol}")

                            if results:

                                for auth_status in results:

                                    if auth_status == "PASS":
                                        st.success("PASS")

                                    elif auth_status == "FAIL":
                                        st.error("FAIL")

                                    elif auth_status == "SOFTFAIL":
                                        st.warning("SOFTFAIL")

                                    else:
                                        st.info(auth_status)

                            else:
                                st.info("NOT FOUND")

                    st.caption(
                        "Results extracted from supplied headers. "
                        "Authentication has not been independently verified."
                    )

                else:
                    st.info("No email headers provided.")
            with wording:
                st.subheader("Suspicious Keywords")

                if detected_keywords:

                    badges = '<div style="display: flex; flex-wrap: wrap; gap: 10px;">'

                    for keyword in detected_keywords:
                        badges += (
                            '<span style="'
                            'background-color: #422006;'
                            'color: #FBBF24;'
                            'border: 1px solid #B45309;'
                            'border-radius: 20px;'
                            'padding: 6px 14px;'
                            'font-size: 14px;'
                            'font-weight: bold;'
                            '">' + escape(keyword) + '</span>'
                        )

                    badges += '</div>'

                    st.markdown(badges, unsafe_allow_html=True)

                else:
                    st.info("No suspicious keywords detected.")
            with artifacts:
                st.subheader("Detected URLs")

                if links:
                    for link in links:
                        st.code(link, language=None)
                else:
                    st.info("No links detected.")
                st.subheader("URL Security Analysis")

                if shortened_links:

                    st.warning(
                        "Shortened URL detected! "
                        "The final destination may be hidden."
                    )

                    for link in shortened_links:
                        st.code(link, language=None)

                elif links:
                    st.info("No known URL shorteners detected.")

                else:
                    st.info("No URLs available for analysis.")
                if ip_links:

                    st.warning(
                        "IP-based URL detected! "
                        "This link uses an IP address instead of a domain name."
                    )

                    for link in ip_links:
                        st.code(link, language=None)

                st.subheader("File Security Analysis")

                if suspicious_files:

                    st.error(
                        "Potentially dangerous file extension detected!"
                    )

                    for file in suspicious_files:
                        st.code(file, language=None)

                    st.warning(
                        "Do not download or open unexpected files. "
                        "Verify the sender before proceeding."
                    )

                else:
                    st.info("No suspicious file extensions detected.")
            if analyze_button:
                save_scan(
                    scan_date=now.strftime("%Y-%m-%d %H:%M:%S"),
                    risk_score=risk_score,
                    risk_level=risk_level,
                    keyword_count=len(detected_keywords),
                    link_count=len(links),
                    suspicious_file_count=len(suspicious_files),
                    sender_score=sender_score,
                    url_score=url_score,
                    auth_score=auth_score, ml_result=ml_label, decision=decision, method=method
                )

                st.success("Scan saved to database successfully!")
            analysis_time = now.strftime("%m/%d/%Y %I:%M %p")
            timestamp = now.strftime("%Y%m%d_%H%M%S")

            report = f"""
    PHISHLAB SECURITY ANALYSIS REPORT
    ========================================

    Date and Time: {analysis_time}
    Analysis Method: Hybrid (Phase 13B classifier, V2.6 rules, cutoff 30)
    Detection Method: {method}
    Final Decision: {decision}\n{summary}\n{chr(10).join(result['url_reasons'])}

    RISK ASSESSMENT
    ----------------------------------------
    Rule Score: {risk_score}/100
    Rule Risk: {risk_level}
    Raw Risk Score: {raw_score}
    Links Detected: {len(links)}

    RISK SCORE BREAKDOWN
    ----------------------------------------
    Suspicious Keywords: {keyword_score} points
    Urgent credential request: {result["direct_request"]} (review minimum adds {result["review_points"]} points)
    Sender Analysis: {sender_score} points
    URL Analysis: {url_score} points
    Suspicious Files: {file_score} points
    Email Authentication: {auth_score} points

    SENDER ANALYSIS
    ----------------------------------------
    Sender Email: {sender or "Not provided"}
    Sender Domain: {sender_domain or "Not available"}

    Sender Warnings:
    {chr(10).join(sender_warnings) or "None detected"}

    EMAIL AUTHENTICATION
    ----------------------------------------
    SPF: {", ".join(auth_results["SPF"]) or "Not found"}
    DKIM: {", ".join(auth_results["DKIM"]) or "Not found"}
    DMARC: {", ".join(auth_results["DMARC"]) or "Not found"}

    SUSPICIOUS KEYWORDS
    ----------------------------------------
    {", ".join(detected_keywords) or "None detected"}

    DETECTED URLS
    ----------------------------------------
    {chr(10).join(links) or "None detected"}

    SHORTENED URLS
    ----------------------------------------
    {chr(10).join(shortened_links) or "None detected"}

    IP-BASED URLS
    ----------------------------------------
    {chr(10).join(ip_links) or "None detected"}

    SUSPICIOUS FILENAMES
    ----------------------------------------
    {chr(10).join(suspicious_files) or "None detected"}

    RECOMMENDED ACTION
    ----------------------------------------
    {recommendation}

    ANALYSIS LIMITATIONS
    ----------------------------------------
    Risk scores are based on detection rules.
    Authentication results are not independently verified.
    Attachment contents have not been scanned.
    A low risk score does not guarantee safety.
    Do not open suspicious URLs listed in this report.

    ========================================
    Generated by PhishLab
    """

            with st.container(border=True):
                st.subheader("AI Security Analysis V2.3")
                connection = ai.status()
                report += f"\nOllama status at export preparation — {connection}\n"
                st.caption(f"Ollama · {ai.MODEL} · {connection}")
                st.caption("Optional. Generate sends up to 200 subject characters and 2,000 body characters to your local Ollama endpoint. Remove sensitive details first. The AI cannot change your score or decision.")
                if len(subject)>200 or len(email)>2000:
                    st.warning("Only the beginning of this message will be analyzed by AI.")
                if connection != "Ready":
                    st.info("Check Ollama, the model and your SSH tunnel. Your regular report is still available.")
                    st.button("Refresh connection")
                if "explanation" not in state and st.button("Generate AI Analysis", disabled=connection!="Ready"):
                    try:
                        with st.spinner("Asking Qwen to explain this email…"):
                            state["explanation"] = ai.explain(subject, email, result)
                    except ai.ERRORS:
                        st.warning("No usable AI response. Check your connection and try again. Your original report is available below.")
                if "explanation" in state:
                    note = "Qwen suggests the topic. PhishLab checks wording and supplies guidance. Sender, file and link warnings come from the local scan."
                    if len(subject)>200 or len(email)>2000:
                        note += " Input shortened."
                    st.caption(note)
                    report += f"\nAI SECURITY ANALYSIS V2.3 ({ai.MODEL})\n{note}\n"
                    for title, content in state["explanation"].items():
                        st.markdown(f"**{title}**")
                        st.text(content)
                        report += f"\n{title}\n{content}\n"
                else:
                    report += "\nNo AI explanation included.\n"

            report += "\n15G PREVIEW (experimental, no effect on score or decision)\n" + preview_text + "\n"
            st.download_button(
                label="📥 Download Security Report",
                data=report,
                file_name=f"PhishLab_Report_{timestamp}.txt",
                mime="text/plain",
                on_click="ignore",
                width="stretch"
            )


with review:
    render_review()
with history:
    render_history()
