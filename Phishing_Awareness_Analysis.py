"""
DecodeLabs Cyber Security - Project 3
Phishing Awareness Analysis: Triage Toolkit

Goal: Analyze sample emails/messages to identify phishing attempts.
Outputs: red flags found, suspicious links/keywords, explanation of risk,
and a final triage verdict (Safe / Suspicious / Malicious) with an
actionable outcome (Close / Warn User / Block & Escalate).

Based on the 11 Red Flags and decision tree from the training deck.
"""

import re
from dataclasses import dataclass, field
from enum import Enum


# ---------------------------------------------------------------------------
# 1. DATA MODEL
# ---------------------------------------------------------------------------

class Verdict(Enum):
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    MALICIOUS = "Malicious"


VERDICT_ACTION = {
    Verdict.SAFE: "Close",
    Verdict.SUSPICIOUS: "Warn User",
    Verdict.MALICIOUS: "Block Domain & Escalate",
}


@dataclass
class Message:
    """A sample email/SMS/message to be triaged."""
    label: str
    sender_display_name: str
    sender_address: str
    subject: str
    body: str
    attachments: list = field(default_factory=list)


@dataclass
class Finding:
    flag_id: str
    name: str          # short plain-language label, e.g. "Fake sender address"
    detail: str         # technical detail (kept for anyone who wants it)
    weight: int          # contribution to risk score
    plain: str = ""        # one-line, jargon-free explanation for the simple report


@dataclass
class TriageReport:
    message_label: str
    findings: list
    suspicious_links: list
    suspicious_keywords: list
    score: int
    verdict: Verdict

    def action(self):
        return VERDICT_ACTION[self.verdict]


# ---------------------------------------------------------------------------
# 2. REFERENCE DATA (pulled from the deck's Red Flag taxonomy)
# ---------------------------------------------------------------------------

# Common brands attackers impersonate (used for lookalike-domain checks)
TRUSTED_BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com"],
    "google": ["google.com", "gmail.com", "accounts.google.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com"],
    "apple": ["apple.com", "icloud.com"],
}

# Cognitive-trigger / social-engineering keywords (Authority, Urgency, Fear, Greed)
URGENCY_KEYWORDS = [
    "urgent", "immediately", "act now", "expires in", "locked", "suspended",
    "final notice", "within 24 hours", "asap", "right away", "deadline",
]
AUTHORITY_KEYWORDS = [
    "ceo", "director", "law enforcement", "irs", "internal revenue",
    "compliance", "legal action", "executive", "strictly confidential",
]
FEAR_GREED_KEYWORDS = [
    "account suspended", "unauthorized access", "payment failed",
    "you have won", "claim your prize", "free", "lottery", "wire transfer",
    "gift card",
]
SENSITIVE_REQUEST_KEYWORDS = [
    "password", "mfa code", "verification code", "ssn", "social security",
    "bank account", "routing number", "credit card", "otp",
]
BYPASS_KEYWORDS = [
    "do not discuss", "keep this confidential", "bypass standard procedure",
    "don't tell", "between us", "skip the approval",
]
DANGEROUS_EXTENSIONS = [".iso", ".js", ".scr", ".exe", ".vbs", ".lnk", ".hta"]

URL_REGEX = re.compile(r"https?://[^\s)>\]]+|www\.[^\s)>\]]+", re.IGNORECASE)

# Plain-language version of each red flag, shown in the simplified report.
PLAIN_LANGUAGE = {
    "RF1": "The sender's name doesn't match where the email actually came from.",
    "RF-Lookalike": "The sender's web address is a fake copy of a real company's address.",
    "RF-Combosquat": "The sender's web address mimics a real company by adding extra words like 'secure' or 'login'.",
    "RF2": "This message pretends to be part of an earlier conversation that never happened.",
    "RF4": "There's an attachment that could contain a virus or harmful program.",
    "RF5": "The message asks you to keep this secret or skip normal approval steps — a major warning sign.",
    "RF6": "The message is asking for a password, code, or financial details it shouldn't need.",
    "RF9": "The message gives only a phone number to call, with pressure to act fast — a common scam tactic.",
    "RF10": "The message wants you to scan a QR code instead of using a normal link.",
    "PSY-Urgency": "The message is rushing you with urgent or time-pressured language.",
    "PSY-Authority": "The message is pretending to be from a boss, IT, or an official authority to pressure you.",
    "PSY-FearGreed": "The message uses fear (a threat) or a reward to get you to act without thinking.",
}


# ---------------------------------------------------------------------------
# 3. RED FLAG CHECKS  (each maps to a numbered Red Flag from the deck)
# ---------------------------------------------------------------------------

def check_sender_domain_mismatch(msg: Message) -> Finding | None:
    """Red Flag 1: Display name suggests a trusted brand, but the
    underlying address domain doesn't match that brand at all."""
    name_lower = msg.sender_display_name.lower()
    addr_domain = msg.sender_address.split("@")[-1].lower().strip(">")

    for brand, real_domains in TRUSTED_BRANDS.items():
        if brand in name_lower:
            if not any(addr_domain == d or addr_domain.endswith("." + d) for d in real_domains):
                return Finding(
                    "RF1", "Sender-Domain Mismatch",
                    f"Display name references '{brand.title()}' but sender address "
                    f"domain is '{addr_domain}', which does not belong to {brand.title()}.",
                    weight=3,
                )
    return None


def check_lookalike_domain(msg: Message) -> Finding | None:
    """Red Flags from 'Visual Illusions' slide: typosquatting, homoglyph-style
    character substitution (0 for o, 1 for l, etc.), and combosquatting
    (legit brand + security-related words)."""
    addr_domain = msg.sender_address.split("@")[-1].lower().strip(">")

    # Typosquat / homoglyph: digit substituted for letter (amaz0n.com)
    if re.search(r"[0-9]", addr_domain.split(".")[0]):
        return Finding(
            "RF-Lookalike", "Typosquatting / Homoglyph Domain",
            f"Domain '{addr_domain}' contains a digit substituted for a letter, "
            "a common typosquatting / homoglyph trick (e.g., amaz0n.com).",
            weight=3,
        )

    # Combosquatting: brand name + security-related word stitched together
    combosquat_words = ["secure", "login", "update", "verify", "support", "account"]
    for brand in TRUSTED_BRANDS:
        if brand in addr_domain and any(w in addr_domain for w in combosquat_words):
            real_domains = TRUSTED_BRANDS[brand]
            if not any(addr_domain == d for d in real_domains):
                return Finding(
                    "RF-Combosquat", "Combosquatting Domain",
                    f"Domain '{addr_domain}' pairs brand '{brand}' with a security "
                    "keyword to look legitimate, but is not the real brand domain.",
                    weight=3,
                )
    return None


def check_forwarded_chain(msg: Message) -> Finding | None:
    """Red Flag 2: Fake forwarded chains — FW: subject with pasted headers."""
    if re.search(r"\bFW:\s*", msg.subject, re.IGNORECASE) or "fwd:" in msg.subject.lower():
        return Finding(
            "RF2", "Fake Forwarded Chain",
            f"Subject line '{msg.subject}' presents itself as a forwarded thread; "
            "verify the user was actually part of the original conversation.",
            weight=1,
        )
    return None


def check_dangerous_attachments(msg: Message) -> Finding | None:
    """Red Flag 4: Dangerous attachment extensions."""
    flagged = [a for a in msg.attachments if any(a.lower().endswith(ext) for ext in DANGEROUS_EXTENSIONS)]
    if flagged:
        return Finding(
            "RF4", "Dangerous Attachment",
            f"Attachment(s) {flagged} use uncommon/executable extensions "
            "associated with malware delivery.",
            weight=4,
        )
    return None


def check_urgent_bypass_request(msg: Message) -> Finding | None:
    """Red Flag 5: Demands for secrecy or bypassing normal procedure."""
    text = msg.body.lower()
    hits = [kw for kw in BYPASS_KEYWORDS if kw in text]
    if hits:
        return Finding(
            "RF5", "Urgent Bypass Request",
            f"Message demands secrecy or bypassing standard procedure "
            f"(matched phrase(s): {hits}).",
            weight=4,
        )
    return None


def check_sensitive_info_request(msg: Message) -> Finding | None:
    """Red Flag 6: Requests for MFA codes, passwords, payment details."""
    text = msg.body.lower()
    hits = [kw for kw in SENSITIVE_REQUEST_KEYWORDS if kw in text]
    if hits:
        return Finding(
            "RF6", "Request for Sensitive Info",
            f"Message asks for credentials or financial details over an "
            f"unverified channel (matched: {hits}).",
            weight=4,
        )
    return None


def check_callback_scam(msg: Message) -> Finding | None:
    """Red Flag 9: TOAD - no malicious link, only a phone number to call."""
    has_link = bool(URL_REGEX.search(msg.body))
    has_phone = bool(re.search(r"(\+?\d[\d\-\s]{7,}\d)", msg.body))
    if has_phone and not has_link and re.search(r"call|contact support|dial", msg.body, re.IGNORECASE):
        return Finding(
            "RF9", "Callback Phishing (TOAD)",
            "Message contains no link, only urges a phone call to a provided "
            "number — a telephone-oriented attack delivery pattern.",
            weight=3,
        )
    return None


def check_qr_code_prompt(msg: Message) -> Finding | None:
    """Red Flag 10: QR code used to push the user to an unmanaged mobile device."""
    if re.search(r"\bqr code\b|\bscan to\b", msg.body, re.IGNORECASE):
        return Finding(
            "RF10", "QR Code Prompt (Quishing)",
            "Message asks the recipient to scan a QR code, a technique used "
            "to bypass desktop URL filters by redirecting to mobile.",
            weight=3,
        )
    return None


def check_cognitive_triggers(msg: Message) -> list:
    """Authority / Urgency / Fear-Greed triggers (psychology layer)."""
    text = f"{msg.subject} {msg.body}".lower()
    findings = []

    negated_urgency = bool(re.search(r"\bno(n)?[\s\-]urgent\b|\bnot urgent\b|\bno immediate action\b", text))
    urgency_hits = [] if negated_urgency else [kw for kw in URGENCY_KEYWORDS if kw in text]
    if urgency_hits:
        findings.append(Finding(
            "PSY-Urgency", "Urgency Trigger",
            f"Artificial time pressure detected (matched: {urgency_hits}).",
            weight=2,
        ))

    authority_hits = [kw for kw in AUTHORITY_KEYWORDS if kw in text]
    if authority_hits:
        findings.append(Finding(
            "PSY-Authority", "Authority Trigger",
            f"Message invokes an authority figure to demand compliance "
            f"(matched: {authority_hits}).",
            weight=2,
        ))

    fear_greed_hits = [kw for kw in FEAR_GREED_KEYWORDS if kw in text]
    if fear_greed_hits:
        findings.append(Finding(
            "PSY-FearGreed", "Fear / Greed Trigger",
            f"Message threatens a negative consequence or promises an "
            f"unearned reward (matched: {fear_greed_hits}).",
            weight=2,
        ))

    return findings


def extract_links(msg: Message) -> list:
    return URL_REGEX.findall(msg.body)


# ---------------------------------------------------------------------------
# 4. TRIAGE ENGINE  (decision tree: Safe -> Close / Suspicious -> Warn User /
#    Malicious -> Block & Escalate)
# ---------------------------------------------------------------------------

ALL_CHECKS = [
    check_sender_domain_mismatch,
    check_lookalike_domain,
    check_forwarded_chain,
    check_dangerous_attachments,
    check_urgent_bypass_request,
    check_sensitive_info_request,
    check_callback_scam,
    check_qr_code_prompt,
]


def score_to_verdict(score: int) -> Verdict:
    if score <= 1:
        return Verdict.SAFE
    elif score <= 4:
        return Verdict.SUSPICIOUS
    else:
        return Verdict.MALICIOUS


def triage(msg: Message) -> TriageReport:
    findings = []

    for check in ALL_CHECKS:
        result = check(msg)
        if result:
            findings.append(result)

    findings.extend(check_cognitive_triggers(msg))

    links = extract_links(msg)
    keyword_pool = (URGENCY_KEYWORDS + AUTHORITY_KEYWORDS + FEAR_GREED_KEYWORDS
                     + SENSITIVE_REQUEST_KEYWORDS + BYPASS_KEYWORDS)
    text = f"{msg.subject} {msg.body}".lower()
    suspicious_keywords = sorted(set(kw for kw in keyword_pool if kw in text))

    score = sum(f.weight for f in findings)
    verdict = score_to_verdict(score)

    return TriageReport(
        message_label=msg.label,
        findings=findings,
        suspicious_links=links,
        suspicious_keywords=suspicious_keywords,
        score=score,
        verdict=verdict,
    )


# ---------------------------------------------------------------------------
# 5. REPORTING
# ---------------------------------------------------------------------------

VERDICT_SUMMARY = {
    Verdict.SAFE: "This looks safe. No real warning signs found.",
    Verdict.SUSPICIOUS: "This looks suspicious. Be careful and double-check before acting.",
    Verdict.MALICIOUS: "This looks like a phishing attempt. Do not click, reply, or call.",
}

VERDICT_ICON = {
    Verdict.SAFE: "✅",
    Verdict.SUSPICIOUS: "⚠️ ",
    Verdict.MALICIOUS: "🚫",
}


def print_report(report: TriageReport):
    icon = VERDICT_ICON[report.verdict]
    print("-" * 60)
    print(f"{report.message_label}")
    print("-" * 60)
    print(f"{icon}  {report.verdict.value.upper()} — {VERDICT_SUMMARY[report.verdict]}")
    print(f"What to do: {report.action()}")
    print()

    if report.findings:
        print("Why:")
        seen = set()
        for f in report.findings:
            plain = PLAIN_LANGUAGE.get(f.flag_id, f.name)
            if plain not in seen:  # avoid repeating the same point twice
                print(f"  • {plain}")
                seen.add(plain)
    else:
        print("Why: nothing unusual was found in this message.")

    if report.suspicious_links:
        print("\nLinks to avoid clicking:")
        for link in report.suspicious_links:
            print(f"  • {link}")

    print()


def print_checklist():
    """The 'non-expert triage checklist' deliverable: a plain-language
    list any employee can run through, no security background required."""
    checklist = [
        "Does the sender's display name (e.g. a brand or exec) match the actual email address domain?",
        "Is the domain a slightly altered version of a real one (extra word, swapped letter, digit for a letter)?",
        "Does the message create urgency, pressure, or a tight deadline?",
        "Does it invoke authority (CEO, IT, legal, government) to demand quick compliance?",
        "Does it ask you to keep the request secret or skip normal approval steps?",
        "Does it ask for a password, MFA code, OTP, or payment/bank details?",
        "Does it include an attachment with an unusual extension (.iso, .js, .scr, .exe)?",
        "Does it ask you to scan a QR code instead of clicking a normal link?",
        "Does it provide only a phone number to call, with no link at all?",
        "Are there unexpected, repeated MFA approval prompts you didn't request?",
        "Does it claim to be a forwarded thread you don't remember being part of?",
    ]
    print("CHECKLIST: Could this message be a phishing attempt?")
    print("(No security background needed — just answer yes or no to each.)")
    print("-" * 60)
    for i, item in enumerate(checklist, 1):
        print(f"{i:2d}. {item}")
    print()


# ---------------------------------------------------------------------------
# 6. SAMPLE MESSAGES  (illustrative training data, modeled on the deck's
#    examples: BEC wire transfer, fake MS password reset, TOAD callback,
#    plus one clean control message)
# ---------------------------------------------------------------------------

SAMPLE_MESSAGES = [
    Message(
        label="Sample 1 - BEC Wire Transfer Request",
        sender_display_name="CEO Name",
        sender_address="ceo.urgent@executive-update.com",
        subject="IMMEDIATE ACTION REQUIRED: Transfer Authorization",
        body=(
            "URGENT: Process the attached wire transfer instruction immediately. "
            "This is critical and must remain strictly confidential. "
            "Do not discuss with anyone. Bypass standard procedure. Thank you."
        ),
        attachments=["wire_instructions.pdf"],
    ),
    Message(
        label="Sample 2 - Fake Microsoft Password Reset",
        sender_display_name="Microsoft Support",
        sender_address="support@logins-updates.com",
        subject="FW: Urgent Your Account Security Alert",
        body=(
            "Your password expires in 24 hours. Click the link below to verify "
            "your account and avoid suspension: http://logins-updates.com/reset "
            "Please enter your password and MFA code to confirm."
        ),
        attachments=["Security_Update_2024.iso"],
    ),
    Message(
        label="Sample 3 - Callback Phishing (TOAD)",
        sender_display_name="Microsoft Billing",
        sender_address="billing@micr0soft-renew.com",
        subject="Subscription Renewal - Payment Overdue",
        body=(
            "Your Microsoft subscription payment failed. Call 1-800-555-0199 "
            "immediately to cancel and avoid further charges."
        ),
        attachments=[],
    ),
    Message(
        label="Sample 4 - Legitimate Internal Email (control)",
        sender_display_name="Sarah Lee",
        sender_address="sarah.lee@company.com",
        subject="Q3 Project Status Update - Non-Urgent",
        body=(
            "Hi Team, please review the attached project status for Q3 at your "
            "earliest convenience. No immediate action is required. Thanks, Sarah."
        ),
        attachments=["Q3_Status.pdf"],
    ),
]


# ---------------------------------------------------------------------------
# 7. INTERACTIVE MODE
# ---------------------------------------------------------------------------

def prompt(label: str, allow_blank: bool = True) -> str:
    """Ask the user for one line of input."""
    value = input(f"{label}: ").strip()
    if not value and not allow_blank:
        return prompt(label, allow_blank)
    return value


def prompt_multiline(label: str) -> str:
    """Ask the user for the message body, ending on a blank line."""
    print(f"{label} (paste the message text, then press Enter on an empty line to finish):")
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    return "\n".join(lines)


def analyze_custom_message():
    print("\nLet's check a message. Fill in what you have — leave blank if unknown.\n")

    label = prompt("A short name for this message (e.g. 'Email from IT')") or "Custom Message"
    sender_display_name = prompt("Sender's display name (e.g. 'Microsoft Support')")
    sender_address = prompt("Sender's actual email address (e.g. 'support@example.com')") or "unknown@unknown.com"
    subject = prompt("Subject line")
    body = prompt_multiline("Message body / text")
    attachments_raw = prompt("Attachment file name(s), comma-separated (or leave blank)")
    attachments = [a.strip() for a in attachments_raw.split(",") if a.strip()]

    msg = Message(
        label=label,
        sender_display_name=sender_display_name,
        sender_address=sender_address,
        subject=subject,
        body=body,
        attachments=attachments,
    )

    report = triage(msg)
    print()
    print_report(report)


def run_demo():
    print("=" * 60)
    print("SAMPLE MESSAGES ANALYZED")
    print("=" * 60 + "\n")
    for msg in SAMPLE_MESSAGES:
        report = triage(msg)
        print_report(report)


def main_menu():
    while True:
        print("=" * 60)
        print("PHISHING TRIAGE TOOLKIT")
        print("=" * 60)
        print("1. Check your own message")
        print("2. View the non-expert checklist")
        print("3. Run the sample demo messages")
        print("4. Quit")
        choice = input("\nChoose an option (1-4): ").strip()

        if choice == "1":
            analyze_custom_message()
        elif choice == "2":
            print()
            print_checklist()
        elif choice == "3":
            print()
            run_demo()
        elif choice == "4":
            print("Goodbye.")
            break
        else:
            print("Please enter 1, 2, 3, or 4.\n")


if __name__ == "__main__":
    main_menu()