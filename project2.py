import re
import unicodedata
from urllib.parse import urlparse
import streamlit as st

st.set_page_config(page_title="Phishing Detection System", page_icon="🛡️", layout="centered")

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\basap\b", r"\bverify now\b",
    r"\bact now\b", r"\blimited time\b", r"\bexpired\b", r"\bwarning\b",
    r"\bfinal notice\b", r"\bwithin 24 hours\b", r"\baction required\b",
    r"\byour account will be closed\b", r"\bsuspended today\b",
]

SENSITIVE_PATTERNS = [
    r"\bpassword\b", r"\botp\b", r"\bpin\b", r"\bbank account\b",
    r"\bcredit card\b", r"\bcvv\b", r"\bsecurity code\b", r"\blogin\b",
    r"\bverify your account\b", r"\bconfirm your identity\b", r"\bpayment details\b",
]

IMPERSONATION_PATTERNS = [
    r"\bbank\b", r"\bpaypal\b", r"\bmicrosoft\b", r"\bapple\b", r"\bamazon\b",
    r"\bgovernment\b", r"\bpost office\b", r"\bdelivery company\b",
    r"\btax authority\b", r"\bpolice\b", r"\bsupport team\b",
    r"\bit department\b", r"\bdubai police\b", r"\bemirates post\b",
]

THREAT_PATTERNS = [
    r"\bsuspended\b", r"\bblocked\b", r"\bterminated\b", r"\blocked\b",
    r"\bpenalty\b", r"\blegal action\b", r"\bsecurity alert\b",
    r"\bunauthorized access\b", r"\bfailed to pay\b", r"\bfine\b",
    r"\btoll\b", r"\bviolation\b",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
    "shorturl.at", "cutt.ly", "rb.gy", "tiny.cc", "rebrand.ly"
}

TRUSTED_DOMAINS = {
    "forms.office.com", "office.com", "microsoft.com", "outlook.com",
    "teams.microsoft.com", "google.com", "docs.google.com",
    "drive.google.com", "forms.gle", "zoom.us",
}

SAFE_EXAMPLES = [
    "Hello Mohammed, your appointment is confirmed for tomorrow at 4:00 PM. Please reply if you need to reschedule.",
    "Dear Student, your library book renewal has been completed successfully. You can return the book on or before 12 May.",
    "Hi Ahmed, thank you for submitting your assignment. Your instructor will review it and send feedback next week."
]

SUSPICIOUS_EXAMPLES = [
    "Your parcel could not be delivered. Please confirm your address here: www.delivery-update-center.com",
    "We noticed unusual activity on your service account. Review the message here: www.account-check-notice.net",
    "Your subscription payment could not be processed. Update your billing information here: www.billing-review-portal.com"
]

HIGH_RISK_EXAMPLES = [
    "URGENT! Your bank account will be suspended today. Verify your login and OTP immediately at bit.ly/secure-bank-update",
    "Final Notice: Your email account will be terminated unless you confirm your password now at http://tinyurl.com/account-verify-now",
    "Security Alert! Your payment profile has been locked. Confirm your bank account and PIN now at https://shorturl.at/pay-secure"
]

st.markdown("""
<style>
.block-container { padding-top: 1.5rem; padding-bottom: 1.5rem; }
.main-title { text-align: center; padding: 0.5rem 0 0.2rem 0; }
.sub-text { text-align: center; color: #666; margin-bottom: 1rem; }
.score-card { padding: 14px 18px; border-radius: 14px; margin-top: 12px; margin-bottom: 14px; border: 2px solid; background: rgba(255,255,255,0.03); }
.breakdown-box { padding: 12px 14px; border-radius: 12px; border: 1px solid rgba(150,150,150,0.35); margin-top: 10px; margin-bottom: 14px; background: rgba(255,255,255,0.02); }
.footer-box { text-align: center; padding: 18px 10px 8px 10px; color: #888; }
</style>
""", unsafe_allow_html=True)

def normalize_text(text: str) -> str:
    return unicodedata.normalize("NFKC", text).lower()

def extract_urls(text: str):
    return re.findall(r'(https?://[^\s]+|www\.[^\s]+)', text.lower())

def has_mixed_or_deceptive_unicode(text: str) -> bool:
    non_ascii_letters = [ch for ch in text if ch.isalpha() and ord(ch) > 127]
    ascii_letters = [ch for ch in text if ch.isalpha() and ord(ch) <= 127]
    return len(non_ascii_letters) >= 2 and len(ascii_letters) >= 10

def get_domain(url: str) -> str:
    cleaned = url if url.startswith("http") else "http://" + url
    return urlparse(cleaned).netloc.lower().replace("www.", "")

def is_trusted_domain(domain: str) -> bool:
    if domain in TRUSTED_DOMAINS:
        return True
    if domain.endswith(".edu") or domain.endswith(".ac.ae") or domain.endswith(".gov.ae") or domain.endswith(".microsoft.com"):
        return True
    return False

def match_patterns(text: str, patterns):
    return [p for p in patterns if re.search(p, text)]

def analyze_links(urls, normalized_text):
    suspicious_links = []
    trusted_links = []
    unverified_links = []
    link_notes = []

    for url in urls:
        domain = get_domain(url)
        cleaned = url if url.startswith("http") else "http://" + url
        parsed = urlparse(cleaned)

        if is_trusted_domain(domain):
            trusted_links.append(url)
            link_notes.append(f"{url} → trusted-looking domain: {domain}")
            continue

        suspicious = False
        if any(short in domain for short in SHORTENERS):
            suspicious = True
        elif re.search(r"[0-9]", domain) and any(re.search(p, normalized_text) for p in IMPERSONATION_PATTERNS):
            suspicious = True
        elif "-" in domain and any(brand in domain for brand in ["bank", "paypal", "amazon", "apple", "microsoft", "police"]):
            suspicious = True
        elif len(parsed.query) > 12:
            suspicious = True
        elif len(domain.split(".")) > 3:
            suspicious = True

        if suspicious:
            suspicious_links.append(url)
            link_notes.append(f"{url} → suspicious-looking domain: {domain}")
        else:
            unverified_links.append(url)
            link_notes.append(f"{url} → unverified domain: {domain}")

    return suspicious_links, trusted_links, unverified_links, link_notes

def score_message(text: str):
    normalized_text = normalize_text(text)
    reasons = []
    safe_reasons = []
    score = 0
    matched_features = []
    score_breakdown = []

    urgency_hits = match_patterns(normalized_text, URGENCY_PATTERNS)
    sensitive_hits = match_patterns(normalized_text, SENSITIVE_PATTERNS)
    impersonation_hits = match_patterns(normalized_text, IMPERSONATION_PATTERNS)
    threat_hits = match_patterns(normalized_text, THREAT_PATTERNS)

    if urgency_hits:
        score += 2
        matched_features.append("Urgency / pressure")
        reasons.append("Urgency or time-pressure language was detected in the message.")
        score_breakdown.append(("Urgency / pressure", "+2"))
    else:
        safe_reasons.append("No strong urgency or time-pressure language was detected.")

    if sensitive_hits:
        score += 3
        matched_features.append("Sensitive information request")
        reasons.append("The message asks for sensitive information such as login, payment, or identity details.")
        score_breakdown.append(("Sensitive information request", "+3"))
    else:
        safe_reasons.append("The message does not directly ask for passwords, OTPs, or banking details.")

    if impersonation_hits:
        score += 2
        matched_features.append("Possible impersonation")
        reasons.append("The message appears to reference or imitate a trusted authority, organization, or brand.")
        score_breakdown.append(("Possible impersonation", "+2"))
    else:
        safe_reasons.append("The message does not strongly imitate a bank, police service, or major brand.")

    if threat_hits:
        score += 2
        matched_features.append("Threat / fear language")
        reasons.append("Threat, penalty, or warning language was detected in the message.")
        score_breakdown.append(("Threat / fear language", "+2"))
    else:
        safe_reasons.append("The message does not contain obvious threat or penalty language.")

    if has_mixed_or_deceptive_unicode(text):
        score += 2
        matched_features.append("Possible lookalike characters")
        reasons.append("The text may contain visually deceptive characters that imitate normal English letters.")
        score_breakdown.append(("Possible lookalike characters", "+2"))

    urls = extract_urls(text)
    suspicious_links, trusted_links, unverified_links, link_notes = analyze_links(urls, normalized_text)

    if suspicious_links:
        score += 3
        matched_features.append("Suspicious link")
        reasons.append("The message contains a shortened or suspicious-looking link.")
        score_breakdown.append(("Suspicious link", "+3"))
    elif trusted_links:
        safe_reasons.append("The message includes a link that appears to belong to a known or trusted domain.")
    elif unverified_links:
        score += 2
        matched_features.append("Unverified link")
        reasons.append("The message contains a link from an unverified domain, so caution is recommended.")
        score_breakdown.append(("Unverified link", "+2"))
    else:
        safe_reasons.append("The message does not include any clickable link.")

    if urls and suspicious_links and (urgency_hits or impersonation_hits or threat_hits):
        score += 2
        matched_features.append("High-risk combination pattern")
        reasons.append("The message combines a suspicious link with urgency, threat, or impersonation indicators.")
        score_breakdown.append(("High-risk combination pattern", "+2"))

    if text.count("!") >= 2:
        score += 1
        matched_features.append("Emotional emphasis")
        reasons.append("The message uses excessive punctuation that may increase pressure on the user.")
        score_breakdown.append(("Emotional emphasis", "+1"))

    if trusted_links and not threat_hits and not sensitive_hits and score > 0:
        score = max(0, score - 2)
        safe_reasons.append("A trusted-looking domain reduces the overall risk in this message.")
        score_breakdown.append(("Trusted domain reduction", "-2"))

    if score <= 1:
        risk = "SAFE"
        color = "green"
    elif score <= 5:
        risk = "SUSPICIOUS"
        color = "orange"
    else:
        risk = "HIGH RISK"
        color = "red"

    return {
        "score": score,
        "risk": risk,
        "color": color,
        "reasons": reasons,
        "safe_reasons": safe_reasons,
        "features": matched_features,
        "urls": urls,
        "link_notes": link_notes,
        "score_breakdown": score_breakdown,
    }

def reset():
    st.session_state.message = ""

def cycle_example(category: str):
    key_index = f"{category.lower().replace('-', '_').replace(' ', '_')}_example_index"
    if key_index not in st.session_state:
        st.session_state[key_index] = 0

    if category == "Safe":
        items = SAFE_EXAMPLES
    elif category == "Suspicious":
        items = SUSPICIOUS_EXAMPLES
    else:
        items = HIGH_RISK_EXAMPLES

    current = items[st.session_state[key_index] % len(items)]
    st.session_state.message = current
    st.session_state[key_index] = (st.session_state[key_index] + 1) % len(items)

st.markdown('<h1 class="main-title">🛡️ Explainable Phishing Detection System</h1>', unsafe_allow_html=True)
st.markdown('<p class="sub-text">A user-focused prototype that analyzes a message and explains phishing warning signs in simple language.</p>', unsafe_allow_html=True)

with st.expander("About this project"):
    st.write(
        "This prototype is designed for non-technical users. "
        "Instead of only saying whether a message is dangerous, the system explains why it may be suspicious "
        "or why it appears relatively safe."
    )

st.subheader("Load sample messages")
c1, c2, c3 = st.columns(3)
with c1:
    st.button("Safe Example", on_click=cycle_example, args=("Safe",), use_container_width=True)
with c2:
    st.button("Suspicious Example", on_click=cycle_example, args=("Suspicious",), use_container_width=True)
with c3:
    st.button("High-Risk Example", on_click=cycle_example, args=("High Risk",), use_container_width=True)

message = st.text_area(
    "Paste email, SMS, or online message here",
    height=220,
    key="message",
    placeholder="Example: Your account has been suspended. Click here to verify your details..."
)

a1, a2 = st.columns([1, 1])
with a1:
    analyze = st.button("Analyze Message", type="primary", use_container_width=True)
with a2:
    st.button("Clear", on_click=reset, use_container_width=True)

if analyze:
    if not message.strip():
        st.warning("Please enter a message first.")
    else:
        result = score_message(message)

        st.markdown(
            f'''
            <div class="score-card" style="border-color:{result["color"]};">
                <h3 style="margin:0;">Risk Level: <span style="color:{result["color"]};">{result["risk"]}</span></h3>
                <p style="margin:6px 0 0 0;"><strong>Risk Score:</strong> {result["score"]}</p>
            </div>
            ''',
            unsafe_allow_html=True
        )

        st.subheader("Detected warning signs")
        if result["features"]:
            for item in result["features"]:
                st.write(f"- {item}")
        else:
            st.write("- No major phishing warning signs were detected.")

        st.subheader("Score breakdown")
        if result["score_breakdown"]:
            breakdown_html = "<div class='breakdown-box'>"
            for feature, pts in result["score_breakdown"]:
                breakdown_html += f"<p style='margin:6px 0;'><strong>{feature}</strong>: {pts}</p>"
            breakdown_html += "</div>"
            st.markdown(breakdown_html, unsafe_allow_html=True)
        else:
            st.markdown("<div class='breakdown-box'><p style='margin:0;'>No risk points were added.</p></div>", unsafe_allow_html=True)

        if result["risk"] == "SAFE":
            st.subheader("Why this message appears relatively safe")
            for i, reason in enumerate(result["safe_reasons"], start=1):
                st.write(f"{i}. {reason}")
        else:
            st.subheader("Why this message may be suspicious")
            for i, reason in enumerate(result["reasons"], start=1):
                st.write(f"{i}. {reason}")

            if result["safe_reasons"]:
                st.subheader("Lower-risk indicators also found")
                for i, reason in enumerate(result["safe_reasons"], start=1):
                    st.write(f"{i}. {reason}")

        if result["urls"]:
            st.subheader("Link analysis")
            for note in result["link_notes"]:
                if "suspicious-looking" in note:
                    st.write(f"- ⚠️ {note}")
                elif "trusted-looking" in note:
                    st.write(f"- ✅ {note}")
                else:
                    st.write(f"- ℹ️ {note}")

        st.subheader("User advice")
        if result["risk"] == "SAFE":
            st.info("This message appears relatively safe based on the current prototype checks. Users should still verify unexpected requests through official channels.")
        elif result["risk"] == "SUSPICIOUS":
            st.warning("Do not click links immediately. Verify the sender and confirm the request through an official source before taking action.")
        else:
            st.error("Do not click, reply, or share personal information. Report or delete the message and verify through the official website or organization.")

st.markdown("---")
st.markdown(
    """
    <div class="footer-box">
        <h4 style="margin-bottom:8px;">Made by</h4>
        <p style="margin:0;"><strong>Mohammed M.M. Abuhajjaj</strong></p>
        <p style="margin:4px 0 0 0;">Student ID: 32146660</p>
        <p style="margin:4px 0 0 0;">Batch: 2</p>
    </div>
    """,
    unsafe_allow_html=True
)
