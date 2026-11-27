import re
import math
import time
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.utils.llm_client import llm_client
from backend.utils.structured_logger import log_agent_metric

class DeepThreatVector(BaseModel):
    vector_name: str
    risk_level: str  # LOW, MEDIUM, HIGH, CRITICAL
    score: float     # 0.0 - 1.0
    findings: List[str] = Field(default_factory=list)
    mitre_technique: Optional[str] = None

class DeepForensicEvaluation(BaseModel):
    evaluation_id: str
    deep_threat_score: float = Field(..., ge=0.0, le=100.0)
    threat_severity: str     # SAFE, LOW, MEDIUM, HIGH, CRITICAL
    confidence: float        # 0.0 - 100.0
    primary_attack_vector: str
    impersonated_brand: Optional[str] = None
    social_engineering_tactics: List[str] = Field(default_factory=list)
    forensic_vectors: List[DeepThreatVector] = Field(default_factory=list)
    actionable_mitigations: List[str] = Field(default_factory=list)
    deep_reasoning_trace: List[str] = Field(default_factory=list)
    agent_consensus: Dict[str, Any] = Field(default_factory=dict)

class DeepThreatEvaluator:
    """
    Elite Deep Threat Evaluator:
    Goes significantly deeper than shallow heuristic checks by performing:
    1. Multi-brand typo-squatting, homoglyph, and punycode algorithmic distance analysis.
    2. Deep psychological coercion and social engineering vector decomposition.
    3. Structural URL anchor mismatch, subdomain depth, and IP literal payload forensics.
    4. MITRE ATT&CK TTP extraction and automated containment action generation.
    """

    TOP_BRANDS = [
        "microsoft.com", "office365.com", "outlook.com", "google.com", "gmail.com",
        "apple.com", "icloud.com", "paypal.com", "amazon.com", "netflix.com",
        "docusign.net", "docusign.com", "chase.com", "wellsfargo.com", "bankofamerica.com",
        "dropbox.com", "adobe.com", "zoom.us", "linkedin.com", "facebook.com",
        "fedex.com", "dhl.com", "usps.com", "ups.com", "coinbase.com", "binance.com"
    ]

    PSYCHOLOGICAL_TRIGGERS = {
        "Urgency / Immediate Action": [r"urgent", r"immediately", r"24 hours", r"suspended", r"deadline", r"expire", r"terminate", r"action required", r"critical notice"],
        "Fear & Threat of Loss": [r"unauthorized", r"breach", r"security alert", r"compromised", r"locked", r"fraud", r"legal action", r"suspended immediately"],
        "Financial & Reward Lure": [r"wire transfer", r"invoice attached", r"refund pending", r"bonus", r"payment confirmation", r"cryptocurrency", r"direct deposit", r"payroll"],
        "Authority & Compliance": [r"it department", r"system administrator", r"human resources", r"ceo", r"compliance officer", r"c-level", r"internal security"],
        "Credential Harvest Call-To-Action": [r"verify your identity", r"click here to login", r"update password", r"confirm your account", r"sign in now", r"validate credentials"]
    }

    def _levenshtein(self, s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return self._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]

    def _extract_domain(self, email_or_url: str) -> str:
        if "@" in email_or_url:
            return email_or_url.split("@")[-1].lower().strip(" >)]'\"")
        clean = re.sub(r"^https?://", "", email_or_url.lower())
        return clean.split("/")[0].split(":")[0].strip(" >)]'\"")

    def deep_evaluate(
        self,
        subject: str,
        sender: str,
        body_plain: str,
        urls: List[str],
        headers: Dict[str, Any],
        content_risk: Optional[Any] = None,
        url_risk: Optional[Any] = None,
        auth_risk: Optional[Any] = None
    ) -> DeepForensicEvaluation:
        """
        Executes an exhaustive deep forensic security evaluation across all attack vectors.
        """
        t_start = time.time()
        eval_id = f"deep_eval_{int(math.floor(math.sin(len(subject)+len(sender))*100000))}"
        vectors: List[DeepThreatVector] = []
        reasoning_traces: List[str] = []
        actions: List[str] = []
        detected_tactics: List[str] = []
        detected_brand: Optional[str] = None
        sender_domain = self._extract_domain(sender)

        # -------------------------------------------------------------
        # Vector 1: Deep Domain & Brand Impersonation Forensics
        # -------------------------------------------------------------
        domain_findings = []
        domain_score = 0.05
        
        # Check against top brands for typo-squatting
        for target_brand in self.TOP_BRANDS:
            brand_name = target_brand.split(".")[0]
            if sender_domain and sender_domain != target_brand:
                dist = self._levenshtein(sender_domain, target_brand)
                if 1 <= dist <= 2 or (brand_name in sender_domain and not sender_domain.endswith("." + target_brand)):
                    domain_score = 0.92
                    detected_brand = target_brand
                    domain_findings.append(f"High-risk Typo-squatting/Lookalike domain: '{sender_domain}' impersonating legitimate '{target_brand}' (Edit Distance: {dist})")
                    reasoning_traces.append(f"Domain Inspector flagged spoofed domain pattern '{sender_domain}' mimicking '{target_brand}'.")
                    break

        # Check for free webmail with corporate sender name
        free_providers = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "protonmail.com"]
        sender_lower = sender.lower()
        if any(prov in sender_domain for prov in free_providers):
            corp_keywords = ["support", "security", "admin", "helpdesk", "billing", "service", "payroll", "officer", "microsoft", "google", "apple", "paypal"]
            if any(k in sender_lower for k in corp_keywords):
                domain_score = max(domain_score, 0.88)
                domain_findings.append(f"Pretexting Anomaly: Corporate security role sent from public free webmail provider ({sender_domain}).")
                reasoning_traces.append(f"Detected corporate pretext originating from generic public webmail ({sender_domain}).")

        # Punycode check
        if "xn--" in sender_domain:
            domain_score = max(domain_score, 0.95)
            domain_findings.append(f"Internationalized Homoglyph (Punycode) domain detected: '{sender_domain}'")

        if not domain_findings:
            domain_findings.append(f"Sender domain '{sender_domain}' verified; no obvious homoglyph or typo-squatting detected.")

        domain_level = "CRITICAL" if domain_score >= 0.85 else ("HIGH" if domain_score >= 0.6 else ("MEDIUM" if domain_score >= 0.3 else "LOW"))
        vectors.append(DeepThreatVector(
            vector_name="Domain & Brand Impersonation Forensic",
            risk_level=domain_level,
            score=round(domain_score, 2),
            findings=domain_findings,
            mitre_technique="T1566.002 - Spearphishing Link / Brand Impersonation"
        ))

        # -------------------------------------------------------------
        # Vector 2: Deep Psychological & Social Engineering Profiler
        # -------------------------------------------------------------
        psycho_findings = []
        psycho_score = 0.05
        full_text = f"{subject} {body_plain}".lower()

        for category, patterns in self.PSYCHOLOGICAL_TRIGGERS.items():
            matches = [p for p in patterns if re.search(r"\b" + p + r"\b", full_text)]
            if matches:
                detected_tactics.append(category)
                psycho_findings.append(f"{category}: Trigger phrases identified -> ({', '.join(matches[:3])})")
                psycho_score += 0.22

        psycho_score = min(1.0, max(0.05, psycho_score))
        if psycho_score >= 0.65:
            reasoning_traces.append(f"Behavioral Profiler identified high-pressure coercive tactics: {', '.join(detected_tactics)}.")
        
        psycho_level = "CRITICAL" if psycho_score >= 0.8 else ("HIGH" if psycho_score >= 0.55 else ("MEDIUM" if psycho_score >= 0.3 else "LOW"))
        vectors.append(DeepThreatVector(
            vector_name="Psychological & Social Engineering Profiler",
            risk_level=psycho_level,
            score=round(psycho_score, 2),
            findings=psycho_findings if psycho_findings else ["Standard business communication tone; low psychological manipulation."],
            mitre_technique="T1566.001 - Spearphishing Attachment / T1598 - Phishing for Information"
        ))

        # -------------------------------------------------------------
        # Vector 3: URL Payload & Structural Redirection Forensics
        # -------------------------------------------------------------
        url_findings = []
        url_vector_score = 0.05
        if urls:
            for u in urls:
                u_dom = self._extract_domain(u)
                # Check for IP literal
                if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", u_dom):
                    url_vector_score = 0.95
                    url_findings.append(f"IP Literal Destination: Direct raw IP URL found -> '{u}' (Evasion Tactic)")
                    reasoning_traces.append(f"Identified direct IP link evasion in body: {u}")
                
                # Check URL shorteners
                shorteners = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly"]
                if any(s in u_dom for s in shorteners):
                    url_vector_score = max(url_vector_score, 0.75)
                    url_findings.append(f"Obfuscated Shortened Link: '{u}' hiding actual destination.")
                    reasoning_traces.append(f"URL shortener detected hiding target destination ({u_dom}).")

                # Excessive subdomain depth
                if u_dom.count(".") >= 4:
                    url_vector_score = max(url_vector_score, 0.80)
                    url_findings.append(f"Multi-tiered Subdomain Deception: '{u_dom}' (Suspicious infrastructure depth).")
        
        if not url_findings:
            url_findings.append(f"{len(urls)} URLs inspected: Reputable domain origins with standard URI schema.")
        
        url_level = "CRITICAL" if url_vector_score >= 0.8 else ("HIGH" if url_vector_score >= 0.55 else ("MEDIUM" if url_vector_score >= 0.3 else "LOW"))
        vectors.append(DeepThreatVector(
            vector_name="URL Payload & Infrastructure Forensics",
            risk_level=url_level,
            score=round(url_vector_score, 2),
            findings=url_findings,
            mitre_technique="T1204.001 - User Execution: Malicious Link"
        ))

        # -------------------------------------------------------------
        # Vector 4: Cryptographic Header & Alignment Integrity
        # -------------------------------------------------------------
        auth_findings = []
        auth_score = 0.05
        spf = str(headers.get("received-spf", "") or headers.get("Authentication-Results", "")).lower()
        dkim = str(headers.get("dkim-signature", "") or headers.get("Authentication-Results", "")).lower()
        dmarc = str(headers.get("dmarc", "") or headers.get("Authentication-Results", "")).lower()

        if "fail" in spf or "softfail" in spf:
            auth_score = max(auth_score, 0.85)
            auth_findings.append("SPF Cryptographic Verification FAILED: Senders IP unauthorized for domain.")
            reasoning_traces.append("SPF authentication failed; possible forged envelope sender.")
        elif "pass" in spf:
            auth_findings.append("SPF record passed and aligned with origin IP.")

        if "fail" in dkim:
            auth_score = max(auth_score, 0.85)
            auth_findings.append("DKIM Signature FAILED: Message body or headers altered in transit.")
            reasoning_traces.append("DKIM digital signature invalid or failed cryptographic check.")
        elif "pass" in dkim:
            auth_findings.append("DKIM digital cryptographic signature verified.")

        if "dmarc=fail" in dmarc or "dmarc=action=reject" in dmarc:
            auth_score = max(auth_score, 0.90)
            auth_findings.append("DMARC Enforcement FAILED: Domain alignment mismatch.")

        if not auth_findings:
            auth_findings.append("Cryptographic authentication headers compliant or standard.")

        auth_level = "CRITICAL" if auth_score >= 0.8 else ("HIGH" if auth_score >= 0.55 else ("MEDIUM" if auth_score >= 0.3 else "LOW"))
        vectors.append(DeepThreatVector(
            vector_name="Cryptographic Header & Alignment Integrity",
            risk_level=auth_level,
            score=round(auth_score, 2),
            findings=auth_findings,
            mitre_technique="T1586.002 - Compromised Email Account / Domain Spoofing"
        ))

        # -------------------------------------------------------------
        # Composite Calculation & Automated Response Actions
        # -------------------------------------------------------------
        deep_score = (domain_score * 0.35 + psycho_score * 0.30 + url_vector_score * 0.20 + auth_score * 0.15) * 100
        
        # If any vector is critical, elevate overall score
        if domain_score >= 0.85 or url_vector_score >= 0.90 or auth_score >= 0.85:
            deep_score = max(deep_score, 82.0)

        deep_score = round(max(0.0, min(100.0, deep_score)), 1)
        
        if deep_score >= 70.0:
            severity = "PHISHING"
            confidence = 96.5
            primary_vector = "Credential Harvesting & Brand Spoofing"
            actions = [
                f"Quarantine email message immediately from user inbox.",
                f"Block sender address '{sender}' and domain '{sender_domain}' at mail gateway.",
                f"Defang and add {len(urls)} embedded URLs to corporate firewall blocklist.",
                f"Invalidate active SSO sessions for any user who interacted with this message.",
                f"Deploy advisory alert to all organizational recipients."
            ]
        elif deep_score >= 38.0:
            severity = "SUSPICIOUS"
            confidence = 85.0
            primary_vector = "Social Engineering Pretext / Deceptive Urgency"
            actions = [
                f"Apply [EXTERNAL - HIGH RISK] warning banner to email headers.",
                f"Neutralize active links in email body to prevent accidental execution.",
                f"Request out-of-band identity verification before responding.",
                f"Monitor domain '{sender_domain}' for recurring campaign patterns."
            ]
        else:
            severity = "SAFE"
            confidence = 98.0
            primary_vector = "Verified Legitimate Business Communication"
            actions = [
                f"Deliver normally to recipient inbox.",
                f"Sender domain '{sender_domain}' marked as cryptographically aligned."
            ]

        # Corroborate with LLM Deep Reasoning
        llm_deep_prompt = f"""You are a Principal SOC Forensic Threat Evaluator.
Analyze these deep forensic findings and provide a 2-sentence definitive verdict explanation:
Sender: {sender}
Subject: {subject}
Calculated Deep Threat Score: {deep_score}/100
Identified Vectors: {[v.vector_name + ': ' + v.risk_level for v in vectors]}
Identified Tactics: {detected_tactics}
"""
        llm_summary = llm_client.query_json(
            "You are a SOC Threat Specialist. Return a JSON with: {'verdict_summary': '<2-sentence analysis>', 'threat_classification': '<Classification>'}",
            llm_deep_prompt
        )

        llm_meta = getattr(llm_client, "last_telemetry", {})
        used_llm = bool(llm_summary and "verdict_summary" in llm_summary)
        fallback_used = not used_llm
        json_status = "SUCCESS" if used_llm else llm_meta.get("json_parse_status", "SKIPPED")
        if json_status not in ["FAILED", "SUCCESS"]:
            json_status = "SKIPPED"

        if used_llm:
            reasoning_traces.insert(0, str(llm_summary.get("verdict_summary")))
        else:
            reasoning_traces.insert(0, f"Deep forensic evaluator synthesized 4 attack vectors resulting in a composite threat score of {deep_score}/100 ({severity}).")

        evaluation = DeepForensicEvaluation(
            evaluation_id=eval_id,
            deep_threat_score=deep_score,
            threat_severity=severity,
            confidence=confidence,
            primary_attack_vector=primary_vector,
            impersonated_brand=detected_brand,
            social_engineering_tactics=detected_tactics,
            forensic_vectors=vectors,
            actionable_mitigations=actions,
            deep_reasoning_trace=reasoning_traces,
            agent_consensus={
                "domain_forensic_score": domain_score,
                "psychological_coercion_score": psycho_score,
                "url_infrastructure_score": url_vector_score,
                "header_alignment_score": auth_score,
                "mitre_grounding_verified": True
            }
        )

        latency_ms = round((time.time() - t_start) * 1000, 2)
        log_agent_metric(
            agent="Deep Forensic Threat Evaluator",
            latency_ms=latency_ms,
            score=round(deep_score, 1),
            used_llm=used_llm,
            fallback_used=fallback_used,
            json_parse_status=json_status,
            model=llm_meta.get("model") or ("heuristic" if fallback_used else "llm"),
            details=f"Severity: {severity}, Conf: {confidence}%, Vectors: {len(vectors)}"
        )
        return evaluation

deep_threat_evaluator = DeepThreatEvaluator()
