import re
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.agents.llm_content_agent import ContentRiskOutput
from backend.agents.url_analysis_agent import URLRiskOutput
from backend.agents.header_analysis_agent import AuthRiskOutput
from backend.threat_intel_rag.rag_engine import RetrievedEvidence
from backend.fusion.evidence_fusion import FusedEvidence

class TriggeredRule(BaseModel):
    rule_id: str
    rule_name: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    action: str    # FORCE_PHISHING, FORCE_SUSPICIOUS, FORCE_SAFE, BOOST_RISK, MITIGATE_RISK
    description: str

class RuleEvaluationResult(BaseModel):
    triggered_rules: List[TriggeredRule] = Field(default_factory=list)
    has_hard_override: bool = False
    override_verdict: Optional[str] = None  # SAFE, SUSPICIOUS, PHISHING
    policy_risk_adjustment: float = 0.0
    rule_summary: str = ""

class RuleEngine:
    """
    Deterministic Cybersecurity Policy & Gatekeeper Rule Engine:
    Applies strict, unambiguous security rules based on RFC standards and known attack signatures.
    High-precision rules can directly override LLM hallucination or indecisiveness.
    """

    TARGET_BRANDS = [
        "google", "microsoft", "apple", "amazon", "paypal", "netflix",
        "facebook", "instagram", "linkedin", "twitter", "chase", "wellsfargo",
        "bankofamerica", "citi", "capitalone", "docusign", "dropbox",
        "adobe", "dhl", "fedex", "ups", "usps", "irs", "coinbase", "binance",
        "bank", "support", "billing", "secure", "login", "account", "security"
    ]

    CREDENTIAL_PATTERNS = [
        r"password", r"verify your (account|identity|credentials|email|details|card)",
        r"login", r"log in", r"sign in", r"signin", r"credentials?",
        r"account (suspended|locked|blocked|restricted|deactivated|frozen|disabled|terminated|closed)",
        r"reset (password|passcode|pin)", r"restore access", r"validate credentials?",
        r"security (notice|alert|update)", r"passcode", r"otp", r"two-factor", r"2fa", r"mfa",
        r"confirm (password|identity|account|credentials)", r"reactivate", r"unlock"
    ]

    FINANCIAL_PATTERNS = [
        r"wire transfer", r"wire", r"direct deposit", r"payroll", r"swift code", r"iban",
        r"routing number", r"account number", r"bank transfer", r"remittance", r"invoice",
        r"payment (details|failed|overdue|due|method|update)", r"billing", r"unpaid invoice",
        r"credit card", r"debit card", r"refund pending", r"funds transfer"
    ]

    def evaluate(
        self,
        content_risk: ContentRiskOutput,
        url_risk: URLRiskOutput,
        auth_risk: AuthRiskOutput,
        retrieved_evidence: RetrievedEvidence,
        fused_evidence: FusedEvidence,
        subject: str = "",
        body: str = "",
        sender: str = ""
    ) -> RuleEvaluationResult:
        """Evaluates all deterministic security rules against the gathered multi-agent evidence."""
        triggered: List[TriggeredRule] = []
        override_verdict = None
        has_override = False
        adjustment = 0.0

        # Construct unified lowercase text corpus for deterministic matching
        corpus_parts = [
            subject, body, sender,
            content_risk.intent,
            " ".join(content_risk.detected_tactics),
            " ".join(content_risk.psychological_triggers),
            " ".join(content_risk.suspicious_quotes),
            content_risk.reasoning_summary,
            " ".join(auth_risk.auth_anomalies)
        ]
        corpus = " ".join(corpus_parts).lower()

        has_credential_keywords = (
            any(re.search(p, corpus) for p in self.CREDENTIAL_PATTERNS) or
            any("Credential" in t for t in content_risk.detected_tactics)
        )
        has_financial_language = (
            any(re.search(p, corpus) for p in self.FINANCIAL_PATTERNS) or
            any("Financial" in t for t in content_risk.psychological_triggers)
        )

        # -----------------------------------------------------------------
        # RULE 1: Display-Name vs From-Domain Mismatch + Credential Keywords -> PHISHING
        # -----------------------------------------------------------------
        is_display_spoofed_or_mismatch = (
            auth_risk.display_name_spoofed or
            any("Display Name" in a for a in auth_risk.auth_anomalies)
        )
        if is_display_spoofed_or_mismatch and has_credential_keywords:
            triggered.append(TriggeredRule(
                rule_id="RULE-CRIT-DISPLAY-CRED",
                rule_name="Display-Name vs From-Domain Mismatch with Credential Solicitation",
                severity="CRITICAL",
                action="FORCE_PHISHING",
                description="Email exhibits display-name spoofing/mismatch while requesting login credentials, account verification, or password reset."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 1B: Sender Domain Homoglyph / Typosquatting -> PHISHING
        # -----------------------------------------------------------------
        has_sender_homoglyph = any(
            "Homoglyph" in a or "Typosquatting" in a for a in auth_risk.auth_anomalies
        )
        if has_sender_homoglyph:
            triggered.append(TriggeredRule(
                rule_id="RULE-CRIT-SENDER-TYPO",
                rule_name="Sender Domain Adversarial Homoglyph / Typosquatting",
                severity="CRITICAL",
                action="FORCE_PHISHING",
                description="Sender envelope domain uses character substitution or typosquatting mimicking a protected brand."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 2: Homoglyph / Punycode + Brand Token -> PHISHING
        # -----------------------------------------------------------------
        has_homoglyph_or_punycode = (
            any(u.is_homoglyph for u in url_risk.url_forensic_breakdown) or
            any("xn--" in (u.domain or "").lower() for u in url_risk.url_forensic_breakdown) or
            "xn--" in (auth_risk.sender_domain or "").lower() or
            any("homoglyph" in a.lower() or "punycode" in a.lower() for a in auth_risk.auth_anomalies) or
            any("homoglyph" in f.lower() or "punycode" in f.lower() for u in url_risk.url_forensic_breakdown for f in u.flags)
        )
        has_brand_token = (
            any(u.target_brand_impersonated for u in url_risk.url_forensic_breakdown) or
            any(b in (u.domain or "").lower() for u in url_risk.url_forensic_breakdown for b in self.TARGET_BRANDS) or
            any(b in (auth_risk.sender_domain or "").lower() for b in self.TARGET_BRANDS) or
            bool(content_risk.impersonated_entity)
        )
        if has_homoglyph_or_punycode and has_brand_token:
            triggered.append(TriggeredRule(
                rule_id="RULE-CRIT-HOMOGLYPH-BRAND",
                rule_name="Homoglyph / Punycode Deception with Protected Brand Token",
                severity="CRITICAL",
                action="FORCE_PHISHING",
                description="Email domain or hyperlinks leverage deceptive homoglyphs or IDN Punycode mimicking protected brand infrastructure."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 3: DMARC Fail + 'Verify Password / Wire Transfer' -> PHISHING
        # -----------------------------------------------------------------
        dmarc_actionable_patterns = [
            r"verify (your )?password", r"password", r"wire transfer", r"wire",
            r"transfer (funds|money|payment)", r"direct deposit", r"swift",
            r"ach transfer", r"confirm (password|credentials)", r"update payment method",
            r"restore access", r"account suspended", r"reset password"
        ]
        has_actionable_dmarc_lure = any(re.search(p, corpus) for p in dmarc_actionable_patterns)

        if auth_risk.dmarc_status == "FAIL" and (has_actionable_dmarc_lure or has_credential_keywords):
            triggered.append(TriggeredRule(
                rule_id="RULE-CRIT-DMARC-ACTIONABLE",
                rule_name="DMARC Authentication Failure with Actionable Exploit Payload",
                severity="CRITICAL",
                action="FORCE_PHISHING",
                description="Sender domain failed cryptographic DMARC policy while soliciting credentials, password verification, or wire transfer action."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 4: Reply-To Domain Completely Different + Financial Language -> SUSPICIOUS/PHISHING
        # -----------------------------------------------------------------
        if auth_risk.reply_to_mismatch and has_financial_language:
            # Check if urgency or wire coercion elevates to full PHISHING
            has_urgent_wire = any(re.search(p, corpus) for p in [r"wire", r"urgent", r"immediately", r"direct deposit", r"bank account", r"payroll"])
            if has_urgent_wire or auth_risk.dmarc_status == "FAIL" or auth_risk.spf_status in ["FAIL", "SOFTFAIL"]:
                triggered.append(TriggeredRule(
                    rule_id="RULE-CRIT-REPLYTO-FINANCIAL-PHISH",
                    rule_name="Reply-To Domain Divergence with Urgent Financial Wire Request",
                    severity="CRITICAL",
                    action="FORCE_PHISHING",
                    description="Reply-To address diverges completely from sender domain while soliciting financial transfers, wire payments, or account changes."
                ))
                has_override = True
                override_verdict = "PHISHING"
            elif not has_override:
                triggered.append(TriggeredRule(
                    rule_id="RULE-HIGH-REPLYTO-FINANCIAL",
                    rule_name="Reply-To Domain Divergence with Financial Content",
                    severity="HIGH",
                    action="FORCE_SUSPICIOUS",
                    description="Reply-To domain completely diverges from sender domain in an email discussing invoices, payments, or billing."
                ))
                has_override = True
                override_verdict = "SUSPICIOUS"

        # -----------------------------------------------------------------
        # RULE 5: Raw IPv4 Host in Link
        # -----------------------------------------------------------------
        if any(u.is_ip_address for u in url_risk.url_forensic_breakdown):
            triggered.append(TriggeredRule(
                rule_id="RULE-CRIT-02",
                rule_name="Direct Numerical IP Address in Hyperlink",
                severity="CRITICAL",
                action="FORCE_PHISHING",
                description="Hyperlink uses a direct numerical IPv4 host address instead of a registered domain."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 6: High-Risk URL Typosquatting
        # -----------------------------------------------------------------
        if any(u.is_typosquatted for u in url_risk.url_forensic_breakdown) and not has_override:
            triggered.append(TriggeredRule(
                rule_id="RULE-HIGH-05",
                rule_name="Brand Typosquatting / Lookalike Domain",
                severity="HIGH",
                action="FORCE_PHISHING",
                description="Destination domain is a typosquatted variant of a protected target brand."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 7: Account Suspension / Executive Pretext from Free Webmail
        # Require BOTH free webmail AND strong threat context (brand/exec spoof, suspension threat, or high content/URL risk)
        # -----------------------------------------------------------------
        free_domains = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "protonmail.com", "proton.me", "mail.com", "zoho.com"}
        is_free_sender = (auth_risk.sender_domain or "").lower() in free_domains
        has_suspension_or_exec_lure = (
            content_risk.risk_score >= 0.65
            or bool(content_risk.impersonated_entity)
            or auth_risk.display_name_spoofed
            or any("Time-Pressure" in t or "Impersonation" in t or "BEC" in t for t in content_risk.detected_tactics)
            or any(re.search(p, corpus) for p in [r"account (suspended|locked|blocked|terminated)", r"wire transfer", r"routing number", r"verify your password"])
        )
        if is_free_sender and has_suspension_or_exec_lure and (has_credential_keywords or has_financial_language or content_risk.risk_score >= 0.55) and not has_override:
            triggered.append(TriggeredRule(
                rule_id="RULE-HIGH-05B",
                rule_name="Account Block / Executive Pretext from Free Webmail",
                severity="HIGH",
                action="FORCE_PHISHING",
                description="Email combines an unverified public webmail sender with executive/brand impersonation, suspension threats, or urgent financial/credential coercion."
            ))
            has_override = True
            override_verdict = "PHISHING"

        # -----------------------------------------------------------------
        # RULE 8: Clean Baseline Safe Conditions
        # -----------------------------------------------------------------
        composite_score = float(getattr(fused_evidence, "fused_composite_risk_score", 0.0) or 0.0)
        if (
            (auth_risk.spf_status == "PASS" or auth_risk.dkim_status == "PASS" or auth_risk.dmarc_status == "PASS") and
            auth_risk.dmarc_status != "FAIL" and
            auth_risk.spf_status != "FAIL" and
            auth_risk.dkim_status != "FAIL" and
            not auth_risk.display_name_spoofed and
            not auth_risk.reply_to_mismatch and
            len(url_risk.malicious_urls) == 0 and
            url_risk.url_risk_score < 0.35 and
            content_risk.risk_score < 0.45 and
            composite_score < 45.0 and
            retrieved_evidence.top_similarity_score < 0.60 and
            not has_override and
            not triggered
        ):
            triggered.append(TriggeredRule(
                rule_id="RULE-INFO-06",
                rule_name="Verified Enterprise Cryptographic Authentication",
                severity="LOW",
                action="FORCE_SAFE",
                description="Email passes SPF/DKIM/DMARC authentication checks with clean neural, content, and URL signals."
            ))
            has_override = True
            override_verdict = "SAFE"

        # -----------------------------------------------------------------
        # RULE 9: Legitimate Promotional / Marketing Communication Protection
        # Only protects low-risk authenticated messages (never overrides high content/neural/RAG risk)
        # -----------------------------------------------------------------
        if (
            not has_override and
            (auth_risk.spf_status == "PASS" or auth_risk.dkim_status == "PASS") and
            auth_risk.dmarc_status != "FAIL" and
            auth_risk.spf_status != "FAIL" and
            not auth_risk.display_name_spoofed and
            not auth_risk.reply_to_mismatch and
            len(url_risk.malicious_urls) == 0 and
            url_risk.url_risk_score < 0.35 and
            not any(u.is_ip_address or u.is_homoglyph or u.is_typosquatted or u.has_credential_deception for u in url_risk.url_forensic_breakdown) and
            not any(u.in_site_dom and (u.in_site_dom.has_password_input or u.in_site_dom.has_third_party_form_post) for u in url_risk.url_forensic_breakdown)
        ):
            if content_risk.risk_score < 0.45 and composite_score < 45.0 and retrieved_evidence.top_similarity_score < 0.60:
                triggered.append(TriggeredRule(
                    rule_id="RULE-INFO-07",
                    rule_name="Authenticated Marketing & Transactional Email Gatekeeper",
                    severity="LOW",
                    action="FORCE_SAFE",
                    description="Email is cryptographically authentic from legitimate sender domain with clean neural/content risk and no credential capture."
                ))
                has_override = True
                override_verdict = "SAFE"

        # Formulate rule summary
        if has_override:
            rule_summary = f"Hard Security Policy Override Triggered: {triggered[0].rule_name} -> Mandatory '{override_verdict}' classification."
        elif triggered:
            rule_summary = f"{len(triggered)} advisory security policy rules triggered."
        else:
            rule_summary = "No deterministic hard gatekeeper rules triggered. Proceeding to LLM synthesis."

        return RuleEvaluationResult(
            triggered_rules=triggered,
            has_hard_override=has_override,
            override_verdict=override_verdict,
            policy_risk_adjustment=adjustment,
            rule_summary=rule_summary
        )

rule_engine = RuleEngine()
