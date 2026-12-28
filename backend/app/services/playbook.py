"""Names the likely attack, explains it, and says what usually happens next.

The "what happens next" text is a security playbook (with MITRE ATT&CK references), not a
machine-learned forecast, and is labelled that way in the interface.
"""

from __future__ import annotations

import re
from typing import Any

_I = re.IGNORECASE

# name, plain-language explanation, likely next step, defensive actions, ATT&CK id
PLAYBOOK: dict[str, dict[str, Any]] = {
    "credential_phishing": {
        "title": "Credential phishing", "mitre": "T1566.002 Spearphishing Link",
        "explanation": "The aim is to get someone to type their username and password into a page the attacker controls.",
        "next_step": "If a password is entered, expect a sign-in from an unfamiliar place within minutes, then new mailbox forwarding rules and phishing sent from that account.",
        "actions": ["Do not open the link.", "If you typed your password, change it now on the real website and sign out of all devices.", "Check your account for sign-ins you do not recognise."],
    },
    "business_email_compromise": {
        "title": "Impersonation of a manager or colleague", "mitre": "T1656 Impersonation",
        "explanation": "Someone poses as a trusted person to rush a payment or gift-card purchase. There is often no link or attachment to detect.",
        "next_step": "A reply usually brings payment instructions and more pressure to keep it secret.",
        "actions": ["Do not reply. Call the person on a number you already have.", "Do not pay or buy anything until they confirm it by voice.", "Warn colleagues, especially anyone who handles payments."],
    },
    "payment_diversion": {
        "title": "Payment diversion (changed bank details)", "mitre": "T1657 Financial Theft",
        "explanation": "The message asks for a payment or salary to be sent to a different bank account.",
        "next_step": "Once paid, the money is normally moved on within hours and is hard to recover.",
        "actions": ["Do not change the bank details from an email request.", "Confirm with the supplier or employee on a known phone number.", "If money was already sent, call your bank immediately and ask for a recall."],
    },
    "otp_or_kyc_fraud": {
        "title": "Bank, KYC or one-time-code fraud", "mitre": "T1598 Phishing for Information",
        "explanation": "It asks for a PIN, card number or one-time code. Real banks do not ask for these by message.",
        "next_step": "The details are typically used straight away to approve a payment or register a new device.",
        "actions": ["Never share a PIN, card number or one-time code.", "Contact the bank using the number on the card.", "If details were shared, block the card now."],
    },
    "callback_scam": {
        "title": "Fake charge or support-call scam", "mitre": "T1566.004 Spearphishing Voice",
        "explanation": "A fake charge pushes the reader to phone a number, where the 'agent' asks for remote access or card details.",
        "next_step": "On the call, the victim is usually told to install remote-control software.",
        "actions": ["Do not call the number in the message.", "Check the charge in your real account or bank app.", "If remote software was installed, disconnect the device from the network."],
    },
    "delivery_or_refund_scam": {
        "title": "Delivery fee, refund or prize scam", "mitre": "T1566.002 Spearphishing Link",
        "explanation": "A small fee, refund or prize is used to collect card details.",
        "next_step": "The card is usually tested with a small charge before larger ones follow.",
        "actions": ["Do not pay or enter card details.", "Check the parcel or refund on the official website.", "If card details were entered, block the card."],
    },
    "extortion": {
        "title": "Extortion or blackmail", "mitre": "T1657 Financial Theft",
        "explanation": "It claims to hold embarrassing or stolen data and demands payment, often in cryptocurrency. Most are mass-sent bluffs.",
        "next_step": "Paying normally leads to further demands.",
        "actions": ["Do not pay or reply.", "Keep the message as evidence and report it.", "Change any password quoted in the message."],
    },
    "qr_phishing": {
        "title": "QR-code phishing", "mitre": "T1566 Phishing",
        "explanation": "The harmful link is hidden in a QR code so that mail filters and link previews miss it.",
        "next_step": "Scanning moves the victim to a personal phone, where a fake sign-in page collects the password.",
        "actions": ["Do not scan the code.", "Open the real service yourself and check for alerts there.", "Warn others who received it."],
    },
    "suspicious_link": {
        "title": "Suspicious website", "mitre": "T1583.001 Acquire Infrastructure: Domains",
        "explanation": "The web address has features common in fake or throw-away sites.",
        "next_step": "Such pages usually ask for a sign-in or card details, or start a download.",
        "actions": ["Do not open the link or enter any details.", "Need the real website? Type its address yourself.", "If you already entered something, choose \"I already clicked it\" on the result."],
    },
    "brand_impersonation_site": {
        "title": "Website imitating a known brand", "mitre": "T1583.001 Acquire Infrastructure: Domains",
        "explanation": "The address uses a well-known name but does not belong to that company.",
        "next_step": "Expect a copied sign-in page. Stolen passwords are often used within minutes.",
        "actions": ["Do not sign in there. Type the real address yourself.", "If you already typed your password, change it now on the real website.", "Warn whoever sent you the link. Their account may be hacked."],
    },
    "account_attack": {
        "title": "Password guessing or stolen-password testing", "mitre": "T1110 Brute Force",
        "explanation": "There are far more failed sign-ins than normal for one account.",
        "next_step": "If a guess works, expect a successful sign-in followed by access to unusual resources.",
        "actions": ["Lock the account or require a password reset.", "Turn on multi-factor authentication.", "Check whether any sign-in succeeded after the failures."],
    },
    "data_theft": {
        "title": "Unusually large data transfer", "mitre": "T1048 Exfiltration Over Alternative Protocol",
        "explanation": "Much more data than normal was moved in this session.",
        "next_step": "If this is theft, extortion or public release of the data may follow.",
        "actions": ["Confirm with the account owner whether this was a planned export or backup.", "If not, suspend the session and account.", "Find out what was copied and where it went."],
    },
    "reconnaissance": {
        "title": "Wide browsing of systems or files", "mitre": "T1087 / T1083 Discovery",
        "explanation": "The account opened many more resources than usual, which can mean someone is exploring.",
        "next_step": "Exploration is often followed by data being collected and copied out.",
        "actions": ["Ask the account owner if they recognise the activity.", "Review what was opened.", "Limit the account's access until this is explained."],
    },
    "unusual_activity": {
        "title": "Unusual account activity", "mitre": "T1078 Valid Accounts",
        "explanation": "The combination of time, speed and volume does not match normal activity.",
        "next_step": "If the account is compromised, more unusual access or data movement is likely.",
        "actions": ["Check with the account owner.", "Review recent sign-ins and devices.", "Require re-authentication."],
    },
    "suspicious_message": {
        "title": "Suspicious message", "mitre": "T1566 Phishing",
        "explanation": "The wording is close to known phishing or scam messages, but it does not match one specific type.",
        "next_step": "Replying or clicking usually leads to a request for money or personal details.",
        "actions": ["Do not reply, click or download anything.", "Verify the sender another way.", "Report the message and delete it."],
    },
    "log_flood": {
        "title": "Flood of traffic to knock a service offline", "mitre": "T1498 Network Denial of Service",
        "explanation": "Far more requests are being sent than normal use would explain, to make a website or service stop working.",
        "next_step": "The service becomes slow or unreachable. A flood is sometimes used to distract from a break-in.",
        "actions": ["Tell your internet or hosting provider now and ask them to filter the traffic.", "Limit how many requests one address may send.", "Check the other systems too, in case the flood is a distraction."],
    },
    "log_break_in": {
        "title": "Attempt to break in over the network", "mitre": "T1190 Exploit Public-Facing Application",
        "explanation": "Some of the traffic looks like someone looking for a weak spot, guessing passwords or using a known hole.",
        "next_step": "If one attempt works, the attacker usually creates a way back in and moves to other computers.",
        "actions": ["Block the address it came from.", "Install updates on the computer that was targeted.", "Check that computer for new accounts and sign-ins you do not recognise."],
    },
    "log_infected_device": {
        "title": "A device that may be controlled by an attacker", "mitre": "T1071 Application Layer Protocol",
        "explanation": "The traffic looks like an infected device talking to whoever controls it.",
        "next_step": "Infected devices are used to attack others, send junk mail or spread to the rest of the network.",
        "actions": ["Disconnect the device from the network.", "Scan it, or reset it to factory settings and update it.", "Change its password. Never keep the one it came with."],
    },
    "log_malware": {
        "title": "Signs of harmful software", "mitre": "T1204 User Execution",
        "explanation": "What was measured looks like known harmful software and not like ordinary programs.",
        "next_step": "Harmful software may steal passwords, spy on the user or lock files and ask for money.",
        "actions": ["Disconnect the computer or phone from the network.", "Run a full scan with your security software, and remove the app if this is a phone.", "Change important passwords from another device."],
    },
    "log_web_attack": {
        "title": "Attack on a website", "mitre": "T1190 Exploit Public-Facing Application",
        "explanation": "Someone sent commands to the website, hidden inside ordinary-looking requests. This shows an attempt, not that it worked.",
        "next_step": "If the website is not protected, the attacker can read or change its database, or run scripts in visitors' browsers.",
        "actions": ["Block the address it came from.", "Ask whoever runs the website to check these requests and update its software.", "Check the database for unexpected changes."],
    },
    "log_unusual": {
        "title": "Unusual activity on a server", "mitre": "T1078 Valid Accounts",
        "explanation": "The programs on this server are behaving differently from normal servers. That can be an attack, or just new software.",
        "next_step": "If it is an attack, expect new programs, new accounts and connections to unknown addresses.",
        "actions": ["Ask whoever runs the server whether something was changed at that time.", "Look at the rows listed under Technical details.", "If nobody can explain it, disconnect the server and investigate."],
    },
}

_LOG_STORIES = {
    "ddos": "log_flood", "dos": "log_flood", "botnet": "log_infected_device", "malware": "log_malware", "ransomware": "log_malware", "spyware": "log_malware",
    "trojan": "log_malware", "web": "log_web_attack", "sqli": "log_web_attack", "xss": "log_web_attack", "unusual": "log_unusual",
}


def log_story(result: dict[str, Any]) -> dict[str, Any] | None:
    if (result.get("risk_score") or 0) < 50:
        return None
    return attack_story(_LOG_STORIES.get(result["main_finding"], "log_break_in"))

# (attack type, pattern groups that must ALL match, minimum score that the match justifies)
_TACTICS: list[tuple[str, list[str], float]] = [
    ("extortion", [r"\b(bitcoin|btc|crypto wallet|monero)\b", r"\b(webcam|recorded you|your files|hacked|share the video|your contacts|leak)\b"], 90),
    ("otp_or_kyc_fraud", [r"\b(submit|enter|send|reply with|share|provide|verification at|update)\b[^.]{0,80}\b(otp|pin|cvv|card number|one[- ]time (code|password))\b"], 80),
    ("otp_or_kyc_fraud", [r"\bkyc\b", r"\b(block|suspend|expire|deactivat|freez)", r"(https?://|\bclick|\blink\b|\bcall\b)"], 80),
    ("payment_diversion", [
        r"\b(new|changed?|updated?|different)\b[^.]{0,60}\b(bank|account|beneficiary|direct deposit)\b|\b(bank|account|beneficiary|direct deposit)\b[^.]{0,60}\b(has changed|have changed|new|updated|changed)\b",
        r"\b(invoice|remit|payment|payments|salary|payroll|transfer|deposited)\b",
        r"\b(please|kindly|can you|could you|need)\b",
    ], 65),
    ("business_email_compromise", [r"\bgift ?cards?\b", r"\b(codes?|scratch|photos?|pictures?|numbers)\b", r"\b(send|email|text|reply)\b"], 85),
    ("business_email_compromise", [r"\b(wire|transfer|payment)\b", r"\b(confidential|discreet|don'?t (tell|discuss|call|mention)|keep this between|cannot talk|can'?t talk|in a meeting)\b", r"\b(urgent|today|now|asap|immediately|end of day)\b"], 80),
    ("callback_scam", [r"\b(call|phone|dial)\b[^.]{0,60}\b(support|billing|helpline|toll|number|us at|immediately|team)\b", r"\b(charged?|renewed|purchase|subscription|order)\b", r"\b(did not|didn'?t|not authori[sz]e|cancel|dispute)\b", r"(\+?\d[\d\s().-]{8,}\d|refund|remote|number below)"], 70),
    ("qr_phishing", [r"\bqr[- ]?code\b", r"\b(scan)\b", r"\b(authenticat|sign[- ]?in|log[- ]?in|verify|account|mfa|password)"], 75),
    ("delivery_or_refund_scam", [r"\b(parcel|package|shipment|delivery|customs|refund|prize|lottery|won)\b", r"\b(fee|charge|unpaid|pay|card details|bank details|claim)\b", r"(https?://|\bclick\b|\bhere\b)", r"\b(hold|held|failed|could not|within \d+|expire|release|eligible|congratulations|before)\b"], 70),
    ("credential_phishing", [r"\b(sign|log)[- ]?in\b|\bverify\b|\bvalidate\b|\bconfirm (your|you)\b|\bpassword\b", r"\b(suspend|lock|clos|disabl|terminat|expire|restrict|lose access|deactivat)\w*", r"(https?://|\bclick\b|\blink below\b)", r"\b(within|immediately|urgent|today|now|avoid)\b"], 70),
    ("credential_phishing", [r"\b(shared|document|voicemail|voice message|fax|signature)\b", r"\b(sign|log)[- ]?in with your\b[^.]{0,40}\b(work|email|office|company|corporate|account|password)"], 65),
]


def detect_tactics(subject: str, body: str) -> list[dict[str, Any]]:
    """Match known fraud patterns. Every group in a pattern must be present, so one word is never enough."""
    text = f"{subject or ''}\n{body or ''}"
    hits: dict[str, dict[str, Any]] = {}
    for kind, groups, minimum in _TACTICS:
        found = [re.search(g, text, _I) for g in groups]
        if all(found):
            quote = " … ".join(dict.fromkeys(" ".join(m.group(0).split())[:60] for m in found if m))
            if kind not in hits or minimum > hits[kind]["minimum_score"]:
                hits[kind] = {"type": kind, "title": PLAYBOOK[kind]["title"], "matched": quote, "minimum_score": minimum}
    return sorted(hits.values(), key=lambda h: -h["minimum_score"])


def attack_story(kind: str | None) -> dict[str, Any] | None:
    if kind is None:
        return None
    return {"type": kind, "basis": "playbook", **PLAYBOOK[kind]}


def classify_url(result: dict[str, Any]) -> str:
    features = {r["feature"] for r in result.get("policy", {}).get("reasons", [])}
    return "brand_impersonation_site" if any(f.startswith("brand_") for f in features) else "suspicious_link"


def classify_behavior(result: dict[str, Any]) -> str:
    top = [f["feature"] for f in result.get("unusual_features", []) if f.get("direction") == "above_baseline"]
    for feature, kind in (
        ("failed_login_count", "account_attack"), ("bytes_transferred_mb", "data_theft"), ("unique_resources_accessed", "reconnaissance"),
    ):
        if top and top[0] == feature:
            return kind
    return "unusual_activity"


def pick_story(url: dict[str, Any] | None = None, email: dict[str, Any] | None = None, behavior: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Choose the story for the strongest suspicious signal, or None when nothing is suspicious."""
    options: list[tuple[float, str]] = []
    if email and (email.get("risk_score") or 0) >= 50:
        tactics = email.get("tactics") or []
        kind = tactics[0]["type"] if tactics else ("credential_phishing" if email.get("social_engineering_analysis", {}).get("credential_hits") else "suspicious_message")
        options.append((email["risk_score"] + 1, kind))
    if url and (url.get("risk_score") or 0) >= 50:
        options.append((url["risk_score"], classify_url(url)))
    if behavior and behavior.get("is_anomaly"):
        options.append((behavior.get("risk_score") or 50, classify_behavior(behavior)))
    return attack_story(max(options)[1]) if options else None
