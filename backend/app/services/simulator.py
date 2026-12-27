"""Safe educational Cyber Defense Simulator using strictly fictional synthetic scenarios.

Never performs real-world offensive actions, scanning, malware execution, or system changes.
"""

from __future__ import annotations

from typing import Any

from app.ai.model_manager import get_model_manager
from app.ai.risk_engine import compute_combined_risk

SCENARIOS: dict[str, dict[str, Any]] = {
    "phishing_email_triage": {
        "key": "phishing_email_triage",
        "title": "Phishing Email Investigation",
        "category": "Email Intelligence",
        "difficulty": "Beginner",
        "description": (
            "A fictional employee forwards an urgent email claiming their corporate password "
            "expires in 2 hours and linking to a lookalike portal on an RFC 2606 `.test` domain."
        ),
        "sample_email": {
            "subject": "URGENT: Action Required — Password Expires in 2 Hours",
            "sender": "it-helpdesk@example-notify.test",
            "body": (
                "Dear User, We noticed unauthorized login attempts on your account. "
                "Your account will be suspended within 2 hours unless you verify your account "
                "and reset your password immediately at http://secure-login-verify.example-auth.test/reset. "
                "Do not ignore this final notice. — IT Support Team"
            ),
        },
        "sample_url": "http://secure-login-verify.example-auth.test/reset",
        "workflow": [
            "Isolate the reported message header without clicking embedded links.",
            "Inspect DistilBERT NLP phishing score and linguistic indicators (urgency + credential request).",
            "Analyze the embedded URL using lexical XGBoost features (do not browse directly).",
            "Check whether other mailboxes received the same sender or link indicator.",
            "Open an incident record and notify the user through an out-of-band channel.",
        ],
    },
    "suspicious_url_investigation": {
        "key": "suspicious_url_investigation",
        "title": "Suspicious URL Investigation",
        "category": "URL Intelligence",
        "difficulty": "Beginner",
        "description": (
            "Evaluate a synthetic payroll update link hosted on an unencrypted RFC 5737 "
            "documentation IP address (`203.0.113.19`)."
        ),
        "sample_url": "http://203.0.113.19/microsoft-sso/login/payroll-verify.php?token=99812a",
        "workflow": [
            "Normalize and defang the URL before sharing it in tickets (`hxxp://`).",
            "Review XGBoost phishing probability and TreeSHAP lexical contributions.",
            "Flag raw IP host, insecure HTTP, brand keyword in path, and credential tokens.",
            "Correlate indicator in the Threat Relationship Graph.",
            "Recommend DNS/proxy blocking pending administrator authorization.",
        ],
    },
    "abnormal_login_activity": {
        "key": "abnormal_login_activity",
        "title": "Abnormal Login Activity Review",
        "category": "Behavioral Monitoring",
        "difficulty": "Intermediate",
        "description": (
            "A synthetic authorized log shows service account `svc-demo-04` generating "
            "16 failed logins at 03:10 UTC at 88 requests/hour."
        ),
        "sample_behavior": {
            "actor_id": "svc-demo-04",
            "event_type": "failed_auth",
            "resource": "sso-gateway",
            "source_ip": "198.51.100.42",
            "failed_login_count": 16,
            "hour_of_day": 3.17,
            "session_duration_minutes": 1.5,
            "access_frequency_per_hour": 88.0,
            "unique_resources_accessed": 1,
            "bytes_transferred_mb": 0.4,
        },
        "workflow": [
            "Score the event with Isolation Forest and inspect feature z-score deviations.",
            "Remember: an anomaly is a baseline deviation, not automatic proof of compromise.",
            "Verify scheduled automation jobs, rotated credentials, or approved pen-tests.",
            "Correlate source IP (`198.51.100.42`) against other authentication records.",
            "Recommend MFA audit and temporary rate-limiting if unauthorized.",
        ],
    },
    "incident_prioritization": {
        "key": "incident_prioritization",
        "title": "Multi-Alert Incident Prioritization",
        "category": "SOC Triage",
        "difficulty": "Intermediate",
        "description": (
            "Compare three simultaneous synthetic alerts (low-risk documentation URL, "
            "off-hours data transfer anomaly, and active credential-harvesting email with URL)."
        ),
        "sample_email": {
            "subject": "Final Notice: Verify Your Corporate Payroll Credentials",
            "sender": "payroll-alert@example-corp.test",
            "body": "Please sign in now to confirm your banking details at http://198.51.100.88/payroll/login.php to prevent delay.",
        },
        "sample_url": "http://198.51.100.88/payroll/login.php",
        "sample_behavior": {
            "actor_id": "user-demo-payroll",
            "event_type": "data_export",
            "resource": "payroll-api",
            "source_ip": "198.51.100.88",
            "failed_login_count": 4,
            "hour_of_day": 2.2,
            "session_duration_minutes": 160.0,
            "access_frequency_per_hour": 105.0,
            "unique_resources_accessed": 28,
            "bytes_transferred_mb": 310.0,
        },
        "workflow": [
            "Run the Risk Engine to combine available URL, Email, and Behavior scores.",
            "Recognize missing Threat Intelligence is excluded rather than treated as zero risk.",
            "Rank combined multi-signal alerts above isolated single-feature deviations.",
            "Assign Critical incident to lead analyst and document containment recommendations.",
        ],
    },
    "threat_correlation": {
        "key": "threat_correlation",
        "title": "Cross-Signal Threat Correlation",
        "category": "Threat Graph",
        "difficulty": "Advanced",
        "description": (
            "Trace a fictional end-to-end phishing chain linking an email lure, a `.test` domain, "
            "an RFC 5737 IP address, and an off-hours authentication spike."
        ),
        "sample_email": {
            "subject": "Security Alert: Unauthorized Sign-In Detected",
            "sender": "security@example-help.test",
            "body": "Click the link below immediately to verify your identity: http://auth-check.example-help.test/sso",
        },
        "sample_url": "http://auth-check.example-help.test/sso",
        "sample_behavior": {
            "actor_id": "user-alex-demo",
            "event_type": "login",
            "resource": "vpn-portal",
            "source_ip": "198.51.100.42",
            "failed_login_count": 9,
            "hour_of_day": 1.8,
            "session_duration_minutes": 52.0,
            "access_frequency_per_hour": 64.0,
            "unique_resources_accessed": 14,
            "bytes_transferred_mb": 85.0,
        },
        "workflow": [
            "Map indicator relationships: Email -> URL -> Domain -> IP <- Behavior Event.",
            "Run unified multi-signal scoring with explicit evidence strength tracking.",
            "Prepare executive timeline and PDF incident summary for stakeholders.",
            "Close simulation with defensive lessons learned (MFA hardening, user awareness).",
        ],
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "key": s["key"],
            "title": s["title"],
            "category": s["category"],
            "difficulty": s["difficulty"],
            "description": s["description"],
            "workflow_steps": len(s["workflow"]),
            "is_synthetic": True,
        }
        for s in SCENARIOS.values()
    ]


def run_simulation(scenario_key: str) -> dict[str, Any]:
    """Execute a safe synthetic simulation using actual loaded LYNX AI models where available."""
    if scenario_key not in SCENARIOS:
        raise ValueError(f"Unknown simulation scenario: {scenario_key}")

    scenario = SCENARIOS[scenario_key]
    mgr = get_model_manager()
    mgr.ensure_loaded()

    events: list[dict[str, Any]] = []
    findings: dict[str, Any] = {}
    url_score = None
    email_score = None
    behavior_score = None
    seq = 1

    events.append({
        "sequence_order": seq,
        "event_title": "Synthetic Scenario Initialized",
        "event_type": "start",
        "description": scenario["description"],
        "severity": "low",
        "payload": {"is_synthetic": True, "scenario_key": scenario_key},
    })
    seq += 1

    if "sample_email" in scenario:
        em = scenario["sample_email"]
        em_res = mgr.email_detector.predict(
            subject=em["subject"], body=em["body"], sender=em.get("sender")
        )
        findings["email"] = em_res
        email_score = em_res.get("risk_score")
        events.append({
            "sequence_order": seq,
            "event_title": "Synthetic Email Analyzed (DistilBERT)",
            "event_type": "email_analysis",
            "description": (
                f"Sender: {em.get('sender')} | Prediction: {em_res['prediction']} "
                f"| Risk Score: {email_score if email_score is not None else 'unavailable'} "
                f"| Status: {em_res['model_status']}"
            ),
            "severity": "critical" if (email_score or 0) >= 75 else ("high" if (email_score or 0) >= 50 else "moderate"),
            "payload": {"indicators": em_res.get("indicators", []), "risk_score": email_score},
        })
        seq += 1

    if "sample_url" in scenario:
        u_res = mgr.url_detector.predict(scenario["sample_url"])
        findings["url"] = u_res
        url_score = u_res.get("risk_score")
        events.append({
            "sequence_order": seq,
            "event_title": "Synthetic URL Analyzed (XGBoost Lexical)",
            "event_type": "url_analysis",
            "description": (
                f"Target: {u_res['defanged_url']} | Prediction: {u_res['prediction']} "
                f"| Risk Score: {url_score if url_score is not None else 'unavailable'} "
                f"| Status: {u_res['model_status']}"
            ),
            "severity": "critical" if (url_score or 0) >= 75 else ("high" if (url_score or 0) >= 50 else "moderate"),
            "payload": {"defanged_url": u_res["defanged_url"], "risk_score": url_score},
        })
        seq += 1

    if "sample_behavior" in scenario:
        b_res = mgr.anomaly_detector.predict(scenario["sample_behavior"])
        findings["behavior"] = b_res
        behavior_score = b_res.get("anomaly_score")
        events.append({
            "sequence_order": seq,
            "event_title": "Synthetic Activity Log Scored (Isolation Forest)",
            "event_type": "behavior_analysis",
            "description": (
                f"Actor: {scenario['sample_behavior']['actor_id']} | Prediction: {b_res['prediction']} "
                f"| Anomaly Score: {behavior_score if behavior_score is not None else 'unavailable'} "
                f"| Status: {b_res['model_status']}"
            ),
            "severity": "high" if b_res.get("is_anomaly") else "low",
            "payload": {"actor_id": scenario["sample_behavior"]["actor_id"], "anomaly_score": behavior_score},
        })
        seq += 1

    risk = compute_combined_risk(
        url_score=url_score,
        email_score=email_score,
        threat_intel_score=None,
        behavior_score=behavior_score,
    )
    findings["composite_risk"] = risk

    events.append({
        "sequence_order": seq,
        "event_title": "Composite Risk Engine Assessment",
        "event_type": "risk_scoring",
        "description": risk["explanation"],
        "severity": risk["severity"] if risk["severity"] != "unknown" else "moderate",
        "payload": risk,
    })

    score = int(round(risk["risk_score"])) if risk["risk_score"] is not None else None
    final_assessment = (
        f"[SYNTHETIC SIMULATION] Completed '{scenario['title']}'. "
        f"Composite Risk: {risk['risk_score'] if risk['risk_score'] is not None else 'unavailable'}/100 "
        f"({risk['severity'].upper()}). Evidence strength: {risk['evidence_strength']}. "
        "All actions remained strictly defensive and synthetic — no external systems were scanned or modified."
    )

    return {
        "scenario_key": scenario_key,
        "scenario_title": scenario["title"],
        "summary": scenario["description"],
        "events": events,
        "ai_findings": findings,
        "recommended_workflow": scenario["workflow"],
        "final_assessment": final_assessment,
        "score": score,
        "is_synthetic": True,
    }
