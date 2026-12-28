"""Idempotent database seed script for LYNX AI.

Creates default RBAC roles, initial demo user accounts, provider registry entries,
and clearly labeled SYNTHETIC demonstration records so judges can explore the SOC
immediately before scanning real inputs. All synthetic records carry is_synthetic=True.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.passwords import check_password_strength
from app.core.security import hash_password, verify_password
from app.models.entities import (
    Analysis,
    AnomalyResult,
    AuditLog,
    BehavioralEvent,
    Incident,
    IncidentNote,
    ModelRegistry,
    ProviderConfiguration,
    Role,
    ThreatIndicator,
    ThreatRelationship,
    User,
)


def _now_minus(hours: float = 0, days: float = 0) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days, hours=hours)


def ensure_roles_and_providers(db: Session) -> dict[str, Role]:
    settings = get_settings()
    role_specs = [
        ("admin", "Full SOC platform administration, configuration, and incident management.", {"all": True}),
        ("analyst", "Security analyst able to scan threats, manage incidents, and run simulations.", {"scan": True, "incidents": True, "reports": True}),
        ("viewer", "Read-only observer able to view dashboards, reports, and threat graphs.", {"read": True}),
    ]
    roles: dict[str, Role] = {}
    for name, desc, perms in role_specs:
        role = db.query(Role).filter(Role.name == name).first()
        if role is None:
            role = Role(name=name, description=desc, permissions=perms)
            db.add(role)
            db.flush()
        roles[name] = role

    # Provider registry entries (never expose API keys; only record boolean configured status)
    provider_specs = [
        ("gemini", "llm", "Google Gemini API", bool(settings.gemini_api_key), settings.gemini_model, None),
        ("openai", "llm", "OpenAI API", bool(settings.openai_api_key), settings.openai_model, None),
        (
            "local_llm",
            "llm",
            "Local Hosted LLM (OpenAI-compatible)",
            bool(settings.local_llm_base_url and settings.local_llm_model),
            settings.local_llm_model or None,
            settings.local_llm_base_url or None,
        ),
        ("urlhaus", "threat_intel", "URLhaus (abuse.ch)", settings.enable_external_intelligence, None, "https://urlhaus-api.abuse.ch/v1/"),
        ("phishtank", "threat_intel", "PhishTank", bool(settings.phishtank_api_key) and settings.enable_external_intelligence, None, "https://phishtank.org/"),
        ("virustotal", "threat_intel", "VirusTotal", bool(settings.virustotal_api_key) and settings.enable_external_intelligence, None, "https://www.virustotal.com/api/v3/"),
    ]
    for pname, ptype, dname, is_cfg, model_id, endpoint in provider_specs:
        existing = db.query(ProviderConfiguration).filter(ProviderConfiguration.provider_name == pname).first()
        status_val = "configured" if is_cfg else ("not_configured" if ptype == "llm" else "unavailable")
        if existing is None:
            db.add(
                ProviderConfiguration(
                    provider_name=pname,
                    provider_type=ptype,
                    display_name=dname,
                    is_enabled=is_cfg,
                    is_configured=is_cfg,
                    endpoint_url=endpoint,
                    model_identifier=model_id,
                    status=status_val,
                )
            )
        else:
            existing.is_configured = is_cfg
            existing.status = status_val
            existing.model_identifier = model_id
            existing.endpoint_url = endpoint

    # Model registry baseline entries
    model_specs = [
        ("url_detector", "XGBoost Phishing URL Detector", "xgboost_classifier", "1.0.0", "UCI PhiUSIIL Phishing URL Dataset"),
        ("email_detector", "DistilBERT Phishing Email Detector", "distilbert_sequence_classifier", "2.0.0", "Public email corpora + synthetic modern templates"),
        ("anomaly_detector", "Isolation Forest Behavioral Detector", "isolation_forest", "1.0.0", "Synthetic Authorized Activity Baseline"),
        ("log_detector", "Log and File Checkers", "mixed", "1.0.0", "Public intrusion, malware and web attack datasets"),
    ]
    for mname, dname, mtype, ver, dset in model_specs:
        if db.query(ModelRegistry).filter(ModelRegistry.model_name == mname).first() is None:
            db.add(
                ModelRegistry(
                    model_name=mname,
                    display_name=dname,
                    model_type=mtype,
                    version=ver,
                    status="not_trained",
                    dataset_name=dset,
                )
            )

    db.commit()
    return roles


def ensure_default_users(db: Session, roles: dict[str, Role]) -> tuple[User, User]:
    settings = get_settings()

    admin = db.query(User).filter(User.email == settings.demo_admin_email.lower()).first()
    if admin is None:
        admin = User(
            email=settings.demo_admin_email.lower(),
            full_name="LYNX SOC Admin",
            password_hash=hash_password(settings.demo_admin_password),
            role_id=roles["admin"].id,
            department="Security Operations Center",
        )
        db.add(admin)
        db.flush()

    analyst = db.query(User).filter(User.email == settings.demo_analyst_email.lower()).first()
    if analyst is None:
        analyst = User(
            email=settings.demo_analyst_email.lower(),
            full_name="Maya Chen (Demo Analyst)",
            password_hash=hash_password(settings.demo_analyst_password),
            role_id=roles["analyst"].id,
            department="Threat Response",
        )
        db.add(analyst)
        db.flush()

    db.commit()
    return admin, analyst


def ensure_bootstrap_admin(db: Session, roles: dict[str, Role]) -> None:
    """Create the first administrator from the environment, if there is none."""
    s = get_settings()
    if not (s.bootstrap_admin_email and s.bootstrap_admin_password):
        return
    if db.query(User).filter(User.role_id == roles["admin"].id, User.is_active.is_(True)).first():
        return
    check_password_strength(s.bootstrap_admin_password, s.bootstrap_admin_email)
    email = s.bootstrap_admin_email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    if user is None:
        user = User(email=email, full_name="Administrator", department="Security Operations", role_id=roles["admin"].id, password_hash="")
        db.add(user)
    user.role_id, user.is_active = roles["admin"].id, True
    user.password_hash = hash_password(s.bootstrap_admin_password)
    db.commit()


def disable_demo_accounts(db: Session) -> None:
    """With demo mode off, switch off leftover demo accounts that still use the public passwords."""
    fields = Settings.model_fields
    for role in ("admin", "analyst"):
        email, password = fields[f"demo_{role}_email"].default, fields[f"demo_{role}_password"].default
        user = db.query(User).filter(User.email == email, User.is_active.is_(True)).first()
        if user and verify_password(password, user.password_hash):
            user.is_active = False
            print(f"[LYNX AI] Disabled demo account {email}: it still used its public password.")
    db.commit()


def seed_synthetic_demo_data(db: Session, admin: User, analyst: User) -> None:
    """Populate clearly labeled synthetic demo records ONLY when no analyses exist yet."""
    if db.query(Analysis).count() > 0:
        return

    demo_analyses = [
        Analysis(
            user_id=analyst.id,
            analysis_type="url",
            input_summary="[SYNTHETIC DEMO] hxxp://secure-login-verify[.]example-auth[.]test/account/reset",
            target_value="http://secure-login-verify.example-auth.test/account/reset",
            classification="phishing",
            risk_score=88.0,
            severity="critical",
            confidence=0.88,
            confidence_type="synthetic_demo_score",
            model_name="url_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "subdomain_depth", "observation": "Excessive subdomain nesting mimics brand login portal", "weight": "high"},
                {"feature": "no_https", "observation": "Insecure HTTP scheme used for credential path", "weight": "high"},
                {"feature": "sensitive_keywords", "observation": "Contains 'secure', 'login', 'verify', 'reset' tokens", "weight": "medium"},
            ],
            indicators=["secure-login-verify.example-auth.test", "/account/reset"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Lexical pattern resembles a credential-harvesting URL. Real scans use the trained XGBoost model.",
            recommendations=[
                "Do not click or submit credentials to this URL.",
                "Block domain in DNS/web proxy if confirmed unauthorized.",
                "Run a fresh live scan in URL Intelligence to evaluate with the loaded model.",
            ],
            signal_breakdown={"url": 88.0},
            limitations=["Synthetic demonstration record seeded for initial SOC walkthrough."],
            created_at=_now_minus(days=0, hours=3),
        ),
        Analysis(
            user_id=analyst.id,
            analysis_type="email",
            input_summary="[SYNTHETIC DEMO] Urgent: Password Expiration Within 2 Hours",
            target_value="Subject: Urgent: Password Expiration Within 2 Hours",
            classification="phishing",
            risk_score=82.0,
            severity="critical",
            confidence=0.82,
            confidence_type="synthetic_demo_score",
            model_name="email_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "urgency_pressure", "observation": "Imposes a 2-hour deadline to pressure immediate action", "weight": "high"},
                {"feature": "credential_harvesting", "observation": "Directs recipient to confirm corporate password externally", "weight": "high"},
            ],
            indicators=["urgency-language", "external-login-link", "impersonated-it-helpdesk"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Combines urgency pressure with an external password reset request. Real scans use the fine-tuned DistilBERT model.",
            recommendations=[
                "Verify sender through an out-of-band corporate channel.",
                "Quarantine matching messages across mailboxes if confirmed phishing.",
                "Reset credentials only if the user interacted with the link.",
            ],
            signal_breakdown={"email": 82.0},
            limitations=["Synthetic demonstration record seeded for initial SOC walkthrough."],
            created_at=_now_minus(days=1, hours=5),
        ),
        Analysis(
            user_id=admin.id,
            analysis_type="behavior",
            input_summary="[SYNTHETIC DEMO] Off-hours burst login activity for svc-demo-04",
            target_value="actor=svc-demo-04",
            classification="anomalous",
            risk_score=67.0,
            severity="high",
            confidence=0.67,
            confidence_type="synthetic_demo_score",
            model_name="anomaly_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "failed_login_count", "observation": "14 failed attempts vs ~0.5 baseline", "weight": "high"},
                {"feature": "hour_of_day", "observation": "Activity at 03:15 UTC outside typical business window", "weight": "medium"},
            ],
            indicators=["svc-demo-04", "198.51.100.42"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Statistical deviation from baseline behavior. An anomaly alone does not prove malicious intent.",
            recommendations=[
                "Confirm whether scheduled maintenance or testing occurred.",
                "Review MFA challenge logs for svc-demo-04.",
                "Temporarily throttle repeated authentication failures.",
            ],
            signal_breakdown={"behavior": 67.0},
            limitations=["Synthetic demonstration record; anomaly denotes deviation, not proof of attack."],
            created_at=_now_minus(days=2, hours=2),
        ),
        Analysis(
            user_id=analyst.id,
            analysis_type="url",
            input_summary="[SYNTHETIC DEMO] hxxps://docs[.]python[.]org/3/library/urllib[.]parse[.]html",
            target_value="https://docs.python.org/3/library/urllib.parse.html",
            classification="legitimate",
            risk_score=6.0,
            severity="low",
            confidence=0.94,
            confidence_type="synthetic_demo_score",
            model_name="url_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "https_scheme", "observation": "Standard HTTPS connection with clean hostname structure", "weight": "low"},
            ],
            indicators=["docs.python.org"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Well-formed documentation URL with no suspicious lexical patterns.",
            recommendations=["No immediate defensive action required."],
            signal_breakdown={"url": 6.0},
            limitations=["Synthetic demonstration record seeded for baseline comparison."],
            created_at=_now_minus(days=3, hours=1),
        ),
        Analysis(
            user_id=analyst.id,
            analysis_type="email",
            input_summary="[SYNTHETIC DEMO] Quarterly Architecture Review Notes",
            target_value="Subject: Quarterly Architecture Review Notes",
            classification="legitimate",
            risk_score=11.0,
            severity="low",
            confidence=0.89,
            confidence_type="synthetic_demo_score",
            model_name="email_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "neutral_tone", "observation": "No urgency coercion or credential request phrases detected", "weight": "low"},
            ],
            indicators=[],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Routine internal engineering communication without phishing markers.",
            recommendations=["No defensive action required."],
            signal_breakdown={"email": 11.0},
            limitations=["Synthetic demonstration record seeded for baseline comparison."],
            created_at=_now_minus(days=4, hours=6),
        ),
        Analysis(
            user_id=admin.id,
            analysis_type="combined",
            input_summary="[SYNTHETIC DEMO] Correlated phishing campaign indicator bundle",
            target_value="campaign=synthetic-alpha-01",
            classification="suspicious",
            risk_score=74.0,
            severity="high",
            confidence=0.74,
            confidence_type="weighted_signal_score",
            model_name="lynx_risk_engine",
            model_version="1.0.0",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "multi_signal_correlation", "observation": "URL, email, and behavior deviations overlapped within 6 hours", "weight": "high"},
            ],
            indicators=["secure-login-verify.example-auth.test", "svc-demo-04", "198.51.100.42"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Multi-signal correlation combining URL, email, and behavioral deviations.",
            recommendations=[
                "Escalate to Investigating incident status.",
                "Review related indicators in the Threat Relationship Graph.",
            ],
            signal_breakdown={"url": 88.0, "email": 82.0, "behavior": 67.0},
            limitations=["Synthetic demonstration record; threat intel signal unavailable during seed."],
            created_at=_now_minus(days=5, hours=4),
        ),
        Analysis(
            user_id=analyst.id,
            analysis_type="url",
            input_summary="[SYNTHETIC DEMO] hxxp://203[.]0[.]113[.]19/payroll-update[.]php",
            target_value="http://203.0.113.19/payroll-update.php",
            classification="phishing",
            risk_score=79.0,
            severity="critical",
            confidence=0.79,
            confidence_type="synthetic_demo_score",
            model_name="url_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "ip_literal_host", "observation": "Uses raw documentation IPv4 address (RFC 5737 TEST-NET-3)", "weight": "high"},
            ],
            indicators=["203.0.113.19"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Direct IP-address URL targeting a payroll lure path.",
            recommendations=["Quarantine and inspect originating email headers."],
            signal_breakdown={"url": 79.0},
            limitations=["Synthetic demonstration record using RFC 5737 reserved documentation IP."],
            created_at=_now_minus(days=6, hours=2),
        ),
        Analysis(
            user_id=analyst.id,
            analysis_type="behavior",
            input_summary="[SYNTHETIC DEMO] Normal weekday session for user-elena",
            target_value="actor=user-elena",
            classification="normal",
            risk_score=14.0,
            severity="low",
            confidence=0.86,
            confidence_type="synthetic_demo_score",
            model_name="anomaly_detector",
            model_version="demo-seed",
            model_status="synthetic_demo",
            is_synthetic=True,
            evidence=[
                {"feature": "baseline_alignment", "observation": "Session timing and resource count match historical norms", "weight": "low"},
            ],
            indicators=["user-elena"],
            explanation="SYNTHETIC DEMONSTRATION RECORD: Activity falls within expected baseline variance.",
            recommendations=["No action required."],
            signal_breakdown={"behavior": 14.0},
            limitations=["Synthetic demonstration record."],
            created_at=_now_minus(days=7, hours=3),
        ),
    ]
    db.add_all(demo_analyses)
    db.flush()

    # Synthetic incidents (using RFC 5737 / example.test fictional domains/IPs)
    inc1 = Incident(
        title="[DEMO] Credential Harvesting Portal Lure",
        description="Synthetic demonstration incident representing an investigation into an urgent password-expiration email containing a lookalike login URL.",
        status="Investigating",
        severity="critical",
        category="Phishing",
        source="LYNX AI Synthetic Demo",
        related_analysis_id=demo_analyses[0].id,
        assigned_user_id=analyst.id,
        created_by_user_id=admin.id,
        related_indicators=["secure-login-verify.example-auth.test", "helpdesk@example-notify.test"],
        is_synthetic=True,
        created_at=_now_minus(hours=2),
    )
    inc2 = Incident(
        title="[DEMO] Off-Hours Authentication Failure Burst",
        description="Synthetic demonstration incident for elevated failed login attempts against demo service account svc-demo-04.",
        status="New",
        severity="high",
        category="Behavioral Anomaly",
        source="LYNX AI Synthetic Demo",
        related_analysis_id=demo_analyses[2].id,
        assigned_user_id=analyst.id,
        created_by_user_id=admin.id,
        related_indicators=["svc-demo-04", "198.51.100.42"],
        is_synthetic=True,
        created_at=_now_minus(days=1, hours=4),
    )
    inc3 = Incident(
        title="[DEMO] Raw IP Payroll Update Link",
        description="Synthetic demonstration incident flagging an unencrypted HTTP URL using an RFC 5737 test IP address.",
        status="Contained",
        severity="high",
        category="Suspicious URL",
        source="LYNX AI Synthetic Demo",
        related_analysis_id=demo_analyses[6].id,
        assigned_user_id=admin.id,
        created_by_user_id=analyst.id,
        resolution_notes="Synthetic containment note: indicator added to demo blocklist.",
        related_indicators=["203.0.113.19"],
        is_synthetic=True,
        created_at=_now_minus(days=3),
    )
    db.add_all([inc1, inc2, inc3])
    db.flush()

    db.add_all([
        IncidentNote(
            incident_id=inc1.id,
            author_user_id=analyst.id,
            author_name=analyst.full_name,
            content="Initial synthetic triage started. Verifying email headers and correlated domain indicators.",
            note_type="comment",
        ),
        IncidentNote(
            incident_id=inc3.id,
            author_user_id=admin.id,
            author_name=admin.full_name,
            content="Status updated to Contained during synthetic walkthrough.",
            note_type="status_change",
        ),
    ])

    # Synthetic threat indicators & relationships (RFC 2606 / RFC 5737 reserved safe values)
    ind_email = ThreatIndicator(
        indicator_type="email",
        indicator_value="helpdesk@example-notify.test",
        reputation="suspicious",
        severity="high",
        confidence=0.82,
        source="LYNX Synthetic Demo",
        tags=["demo", "phishing-lure", "urgency"],
        is_synthetic=True,
        first_seen_at=_now_minus(days=1),
        last_seen_at=_now_minus(hours=3),
    )
    ind_url = ThreatIndicator(
        indicator_type="url",
        indicator_value="http://secure-login-verify.example-auth.test/account/reset",
        reputation="malicious",
        severity="critical",
        confidence=0.88,
        source="LYNX Synthetic Demo",
        tags=["demo", "credential-harvesting"],
        is_synthetic=True,
        first_seen_at=_now_minus(days=1),
        last_seen_at=_now_minus(hours=2),
    )
    ind_domain = ThreatIndicator(
        indicator_type="domain",
        indicator_value="example-auth.test",
        reputation="suspicious",
        severity="high",
        confidence=0.78,
        source="LYNX Synthetic Demo",
        tags=["demo", "lookalike-domain"],
        is_synthetic=True,
        first_seen_at=_now_minus(days=2),
        last_seen_at=_now_minus(hours=2),
    )
    ind_ip = ThreatIndicator(
        indicator_type="ip",
        indicator_value="198.51.100.42",
        reputation="suspicious",
        severity="high",
        confidence=0.70,
        source="LYNX Synthetic Demo",
        tags=["demo", "rfc5737", "brute-force"],
        is_synthetic=True,
        first_seen_at=_now_minus(days=2),
        last_seen_at=_now_minus(hours=4),
    )
    ind_ip2 = ThreatIndicator(
        indicator_type="ip",
        indicator_value="203.0.113.19",
        reputation="malicious",
        severity="critical",
        confidence=0.79,
        source="LYNX Synthetic Demo",
        tags=["demo", "rfc5737", "payroll-lure"],
        is_synthetic=True,
        first_seen_at=_now_minus(days=4),
        last_seen_at=_now_minus(days=1),
    )
    ind_event = ThreatIndicator(
        indicator_type="event",
        indicator_value="svc-demo-04 off-hours auth burst",
        reputation="suspicious",
        severity="high",
        confidence=0.67,
        source="LYNX Synthetic Demo",
        tags=["demo", "behavioral-anomaly"],
        is_synthetic=True,
        first_seen_at=_now_minus(days=2),
        last_seen_at=_now_minus(days=2),
    )
    ind_inc = ThreatIndicator(
        indicator_type="incident",
        indicator_value=inc1.title,
        reputation="suspicious",
        severity="critical",
        confidence=0.85,
        source="LYNX Synthetic Demo",
        tags=["demo", "active-investigation"],
        is_synthetic=True,
        first_seen_at=_now_minus(hours=2),
        last_seen_at=_now_minus(hours=1),
    )
    db.add_all([ind_email, ind_url, ind_domain, ind_ip, ind_ip2, ind_event, ind_inc])
    db.flush()

    db.add_all([
        ThreatRelationship(
            source_indicator_id=ind_email.id,
            target_indicator_id=ind_url.id,
            relationship_type="contains_url",
            weight=0.95,
            description="[SYNTHETIC] Phishing lure email body references reset URL.",
            analysis_id=demo_analyses[1].id,
            incident_id=inc1.id,
            is_synthetic=True,
        ),
        ThreatRelationship(
            source_indicator_id=ind_url.id,
            target_indicator_id=ind_domain.id,
            relationship_type="hosted_on",
            weight=1.0,
            description="[SYNTHETIC] URL belongs to reserved .test demo domain.",
            analysis_id=demo_analyses[0].id,
            incident_id=inc1.id,
            is_synthetic=True,
        ),
        ThreatRelationship(
            source_indicator_id=ind_domain.id,
            target_indicator_id=ind_ip.id,
            relationship_type="resolves_to",
            weight=0.8,
            description="[SYNTHETIC] Demo correlation mapping to RFC 5737 TEST-NET-2 IP.",
            incident_id=inc1.id,
            is_synthetic=True,
        ),
        ThreatRelationship(
            source_indicator_id=ind_event.id,
            target_indicator_id=ind_ip.id,
            relationship_type="observed_with",
            weight=0.85,
            description="[SYNTHETIC] Repeated failed logins originated from demo IP.",
            analysis_id=demo_analyses[2].id,
            incident_id=inc2.id,
            is_synthetic=True,
        ),
        ThreatRelationship(
            source_indicator_id=ind_url.id,
            target_indicator_id=ind_inc.id,
            relationship_type="linked_to_incident",
            weight=1.0,
            description="[SYNTHETIC] Indicator escalated into active demo incident.",
            incident_id=inc1.id,
            is_synthetic=True,
        ),
        ThreatRelationship(
            source_indicator_id=ind_domain.id,
            target_indicator_id=ind_ip2.id,
            relationship_type="associated_infrastructure",
            weight=0.6,
            description="[SYNTHETIC] Related RFC 5737 TEST-NET-3 payroll lure host.",
            incident_id=inc3.id,
            is_synthetic=True,
        ),
    ])

    # Synthetic behavioral events + anomaly results
    bev_rows = [
        BehavioralEvent(
            actor_id="user-elena",
            event_type="login",
            resource="soc-dashboard",
            source_ip="192.0.2.15",
            failed_login_count=0,
            hour_of_day=10.5,
            session_duration_minutes=45.0,
            access_frequency_per_hour=12.0,
            unique_resources_accessed=4,
            bytes_transferred_mb=3.4,
            is_synthetic=True,
            event_timestamp=_now_minus(hours=8),
        ),
        BehavioralEvent(
            actor_id="svc-demo-04",
            event_type="failed_auth",
            resource="auth-gateway",
            source_ip="198.51.100.42",
            failed_login_count=14,
            hour_of_day=3.25,
            session_duration_minutes=2.0,
            access_frequency_per_hour=68.0,
            unique_resources_accessed=1,
            bytes_transferred_mb=0.3,
            is_synthetic=True,
            event_timestamp=_now_minus(hours=5),
        ),
        BehavioralEvent(
            actor_id="user-marcus",
            event_type="resource_access",
            resource="reports-archive",
            source_ip="192.0.2.28",
            failed_login_count=1,
            hour_of_day=14.0,
            session_duration_minutes=38.0,
            access_frequency_per_hour=18.0,
            unique_resources_accessed=6,
            bytes_transferred_mb=12.5,
            is_synthetic=True,
            event_timestamp=_now_minus(hours=2),
        ),
        BehavioralEvent(
            actor_id="user-priya",
            event_type="resource_access",
            resource="customer-export-api",
            source_ip="198.51.100.77",
            failed_login_count=3,
            hour_of_day=2.5,
            session_duration_minutes=140.0,
            access_frequency_per_hour=92.0,
            unique_resources_accessed=24,
            bytes_transferred_mb=240.0,
            is_synthetic=True,
            event_timestamp=_now_minus(days=1, hours=3),
        ),
    ]
    db.add_all(bev_rows)
    db.flush()

    db.add_all([
        AnomalyResult(
            event_id=bev_rows[1].id,
            analysis_id=demo_analyses[2].id,
            is_anomaly=True,
            anomaly_score=74.5,
            raw_decision_score=-0.16,
            severity="high",
            unusual_features=[
                {"feature": "failed_login_count", "value": 14, "baseline_mean": 0.5, "z_score": 8.4},
                {"feature": "hour_of_day", "value": 3.25, "baseline_mean": 13.0, "z_score": -3.1},
                {"feature": "access_frequency_per_hour", "value": 68.0, "baseline_mean": 14.0, "z_score": 4.5},
            ],
            investigation_status="reviewing",
            model_version="demo-seed",
            model_status="synthetic_demo",
            explanation="[SYNTHETIC DEMO] Unusual authentication failures and off-hours timing relative to baseline.",
            recommended_actions=["Review identity provider logs", "Check for misconfigured automation script"],
            is_synthetic=True,
            created_at=_now_minus(hours=5),
        ),
        AnomalyResult(
            event_id=bev_rows[3].id,
            is_anomaly=True,
            anomaly_score=81.2,
            raw_decision_score=-0.21,
            severity="critical",
            unusual_features=[
                {"feature": "bytes_transferred_mb", "value": 240.0, "baseline_mean": 8.5, "z_score": 7.9},
                {"feature": "unique_resources_accessed", "value": 24, "baseline_mean": 4.2, "z_score": 5.3},
            ],
            investigation_status="open",
            model_version="demo-seed",
            model_status="synthetic_demo",
            explanation="[SYNTHETIC DEMO] Elevated off-hours data transfer volume; requires analyst verification (not proof of exfiltration).",
            recommended_actions=["Confirm authorized batch export job", "Verify session MFA and device posture"],
            is_synthetic=True,
            created_at=_now_minus(days=1, hours=3),
        ),
        AnomalyResult(
            event_id=bev_rows[0].id,
            is_anomaly=False,
            anomaly_score=14.0,
            raw_decision_score=0.14,
            severity="low",
            unusual_features=[],
            investigation_status="benign_baseline",
            model_version="demo-seed",
            model_status="synthetic_demo",
            explanation="[SYNTHETIC DEMO] Consistent with normal weekday activity baseline.",
            recommended_actions=["No action required."],
            is_synthetic=True,
            created_at=_now_minus(hours=8),
        ),
    ])

    db.add(
        AuditLog(
            user_id=admin.id,
            user_email=admin.email,
            action="system.seed_demo_data",
            resource_type="database",
            status="success",
            details={"is_synthetic": True, "analyses_seeded": len(demo_analyses)},
        )
    )
    db.commit()


def run_seed(db: Session) -> None:
    settings = get_settings()
    roles = ensure_roles_and_providers(db)
    ensure_bootstrap_admin(db, roles)
    if settings.seed_demo_data:
        admin, analyst = ensure_default_users(db, roles)
        seed_synthetic_demo_data(db, admin, analyst)
    else:
        disable_demo_accounts(db)
