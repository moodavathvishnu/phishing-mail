import json
import time
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.utils.llm_client import llm_client
from backend.utils.structured_logger import log_agent_metric
from backend.agents.llm_content_agent import ContentRiskOutput
from backend.agents.url_analysis_agent import URLRiskOutput
from backend.agents.header_analysis_agent import AuthRiskOutput
from backend.threat_intel_rag.rag_engine import RetrievedEvidence
from backend.fusion.evidence_fusion import FusedEvidence
from backend.decision.rule_engine import rule_engine, RuleEvaluationResult, TriggeredRule

class FinalDecisionOutput(BaseModel):
    verdict: str = Field(..., description="Final classification: SAFE, SUSPICIOUS, PHISHING")
    risk_score: float = Field(..., ge=0.0, le=100.0, description="Overall risk score out of 100")
    confidence_score: float = Field(..., ge=0.0, le=100.0, description="Confidence level in verdict (0-100%)")
    threat_category: str = Field(..., description="Category: e.g. Credential Harvesting, BEC, Malicious Link, Safe")
    what_happened: str = Field(default="", description="What happened summary")
    why_risky: str = Field(default="", description="Why risky / domain analysis")
    what_to_do: str = Field(default="", description="What to do / recommendation")
    executive_summary: str = Field(..., description="2-3 sentence executive threat briefing")
    key_threat_indicators: List[str] = Field(default_factory=list, description="Top key red flags")
    detailed_soc_analysis: str = Field(..., description="Full SOC technical evaluation")
    remediation_playbook: List[str] = Field(default_factory=list, description="Actionable response steps")
    rule_overrides_applied: bool = False
    triggered_rules: List[TriggeredRule] = Field(default_factory=list)
    decision_engine_mode: str = "Hybrid (Rule Gatekeeper + LLM Reasoning Agent)"

class DecisionEngine:
    """
    Final Decision Engine (Rule + LLM Decision):
    Combines deterministic gatekeeper rules with deep LLM multi-modal reasoning.
    Produces final verdict: SAFE | SUSPICIOUS | PHISHING.
    """

    SYSTEM_PROMPT = """You are the Chief AI Security Decision Officer for an enterprise email defense system.
You are given a comprehensive multi-agent evidence dossier:
1. LLM Content Agent Findings (Content Risk)
2. URL Analysis Forensics (URL Risk)
3. Header Authentication Analysis (Auth Risk)
4. Threat Intel RAG Retrieved Campaign Evidence
5. Fused Risk Composite & Corroborating Evidence
6. Deterministic Gatekeeper Rule Evaluation

Your job is to make the FINAL VERDICT: 'SAFE', 'SUSPICIOUS', or 'PHISHING'.

GUIDELINES:
- 'PHISHING': High likelihood of adversary attack (credential harvesting, malware, BEC wire fraud, deceptive homoglyph link, failed authentication with spoofing).
- 'SUSPICIOUS': Unverified external senders with aggressive payment/invoice urgency, unauthenticated tracking links, high-pressure solicitations, or potential spam without clear exploit payloads.
- 'SAFE': Legitimate context, authentic/official URLs, no coercion, and no credential theft. Legitimate educational announcements, event milestones, congratulatory messages (e.g. course completion, Google/hackathon acceptance), routine transactional receipts, and standard business communication without malicious indicators MUST be classified as 'SAFE'.

CRITICAL PLAIN-ENGLISH & QUOTING REQUIREMENT:
You MUST provide 3 clear, dynamic, email-specific plain-English fields for everyday users:
1. "what_happened": Explain who the sender claims to be vs reality, quoting the exact email subject or key phrase.
2. "why_risky": Explain the specific reason (cryptographic domain check, fake links, or safe verification), citing exact suspicious phrases or domain mismatches.
3. "what_to_do": Direct, actionable instruction for the user.
4. "key_threat_indicators": Quote EXACT suspicious phrases and specific technical discrepancies (e.g. quoted text, failing domains, newly registered IPs).

FEW-SHOT EXAMPLES:

--- Example 1: PHISHING ---
Input:
Subject: Urgent: Verify your Microsoft 365 Password Immediately
Sender: "Microsoft Security" <alerts@ms-security-portal.xyz>
Dossier: Content Agent flags Credential Harvesting quoting "Verify your password now to avoid account termination within 24 hours". URL Agent flags http://ms-security-portal.xyz/login (Password field in DOM, Brand Squatting: Microsoft, Age: 4 days). Header Auth flags SPF: FAIL, DMARC: FAIL.
Output:
{
  "verdict": "PHISHING",
  "risk_score": 97.0,
  "confidence_score": 99.0,
  "threat_category": "Credential Phishing & Brand Impersonation",
  "what_happened": "An unauthorized sender at 'ms-security-portal.xyz' sent an email titled 'Urgent: Verify your Microsoft 365 Password Immediately', pretending to be 'Microsoft Security' and threatening that your account will be terminated in 24 hours.",
  "why_risky": "The sender domain failed SPF and DMARC checks. The link leads to 'http://ms-security-portal.xyz/login', a deceptive 4-day-old website engineered with a fake password form to steal your credentials.",
  "what_to_do": "Do NOT click the link and do NOT enter any login details. Report this email to your IT security administrator immediately.",
  "executive_summary": "High-confidence credential harvesting attack impersonating Microsoft 365. The email utilizes fraudulent authentication and urgent account termination threats quoting 'Verify your password now to avoid account termination within 24 hours'.",
  "key_threat_indicators": [
    "Sender claims to be 'Microsoft Security' but originates from unauthorized domain 'ms-security-portal.xyz'",
    "Psychological coercion quoting 'Verify your password now to avoid account termination within 24 hours'",
    "Cryptographic authentication failed (SPF FAIL, DMARC FAIL)",
    "Embedded link leads to newly registered lookalike credential harvesting domain (Age: 4d)"
  ],
  "detailed_soc_analysis": "Multi-agent evidence confirms high-severity credential harvesting mimicking Microsoft corporate portals. In-site DOM analysis confirmed an input password tag transmitting credentials to an unverified third-party host.",
  "remediation_playbook": [
    "Block sender domain 'ms-security-portal.xyz' across mail gateways.",
    "Block destination URL 'http://ms-security-portal.xyz/login' on corporate DNS/proxies.",
    "Initiate credential rotation for any recipient who interacted with this message."
  ]
}

--- Example 2: SUSPICIOUS ---
Input:
Subject: Past Due: Invoice #84102 - Final Collection Notice
Sender: "Global Accounts" <billing@transact-fast-system.com>
Dossier: Content Agent flags high-pressure billing tactics quoting "Remit wire payment today to prevent legal referral". URL Agent reports clean domain https://transact-fast-system.com/invoice without login forms (Age: 120 days). Header Auth reports SPF: PASS, DKIM: PASS, DMARC: PASS. No prior organizational history.
Output:
{
  "verdict": "SUSPICIOUS",
  "risk_score": 58.0,
  "confidence_score": 78.0,
  "threat_category": "Unverified Invoicing & High-Pressure Payment Request",
  "what_happened": "An external sender from 'billing@transact-fast-system.com' sent an urgent billing notice regarding Invoice #84102 quoting 'Remit wire payment today to prevent legal referral'.",
  "why_risky": "While technical email authentication passed, your organization has no documented history with this vendor and the message uses aggressive legal escalation threats to pressure you into transferring funds.",
  "what_to_do": "Do NOT wire funds or reply with payment information. Forward this message to your Accounts Payable or Finance team for independent verification.",
  "executive_summary": "Suspicious unsolicited invoice notification using coercive payment deadlines. While sender authentication passed, the vendor is unknown and requires financial verification before processing.",
  "key_threat_indicators": [
    "Aggressive collection coercion quoting 'Remit wire payment today to prevent legal referral'",
    "Unknown vendor domain 'transact-fast-system.com' without established billing relationship",
    "Unsolicited demand for wire remittance"
  ],
  "detailed_soc_analysis": "The message passed SPF/DKIM verification. However, content analysis detected severe psychological coercion tactics typical of early-stage Business Email Compromise (BEC) and fake invoice schemes.",
  "remediation_playbook": [
    "Verify invoice authenticity with Accounts Payable using existing internal vendor records.",
    "Do not use contact numbers or email addresses provided in the suspicious message."
  ]
}

--- Example 3: SAFE ---
Input:
Subject: Your weekly Google Cloud Platform billing report
Sender: "Google Cloud Billing" <cloud-billing@google.com>
Dossier: Content Agent reports benign billing summary with 0 suspicious quotes. URL Agent reports official google.com URLs (Established age >10 years, clean DOM). Header Auth reports SPF: PASS, DKIM: PASS, DMARC: PASS matching google.com.
Output:
{
  "verdict": "SAFE",
  "risk_score": 3.0,
  "confidence_score": 99.0,
  "threat_category": "Authentic Transactional Communication",
  "what_happened": "An official cloud services statement was sent by 'Google Cloud Billing' summarizing your regular weekly usage report.",
  "why_risky": "This email is entirely authentic. All cryptographic checks (SPF, DKIM, DMARC) align with google.com, and all links point directly to official Google Cloud infrastructure.",
  "what_to_do": "No action is needed. You may review your billing report safely.",
  "executive_summary": "Verified safe transactional email from Google Cloud. All sender authentication and destination domains are legitimate.",
  "key_threat_indicators": [],
  "detailed_soc_analysis": "Cryptographic authentication fully established for 'google.com'. Domain reputation is established and no credential theft or social engineering cues were identified.",
  "remediation_playbook": [
    "No remediation required. Safe to deliver to user inbox."
  ]
}

You MUST respond with a JSON object strictly matching this schema:
{
  "verdict": "<SAFE | SUSPICIOUS | PHISHING>",
  "risk_score": <float between 0 and 100>,
  "confidence_score": <float between 50 and 100>,
  "threat_category": "<Category title, e.g. Credential Phishing / Executive BEC / Benign Communication>",
  "what_happened": "<Plain English: What happened with this specific email>",
  "why_risky": "<Plain English: Why this is risky or safe>",
  "what_to_do": "<Plain English: Direct instructions on what action to take>",
  "executive_summary": "<2-3 sentence concise executive briefing>",
  "key_threat_indicators": ["<Indicator 1>", "<Indicator 2>", "<Indicator 3>"],
  "detailed_soc_analysis": "<In-depth paragraph explaining technical breakdown and forensic findings>",
  "remediation_playbook": ["<Action step 1>", "<Action step 2>", "<Action step 3>"]
}
"""

    def decide(
        self,
        subject: str,
        sender: str,
        content_risk: ContentRiskOutput,
        url_risk: URLRiskOutput,
        auth_risk: AuthRiskOutput,
        retrieved_evidence: RetrievedEvidence,
        fused_evidence: FusedEvidence
    ) -> FinalDecisionOutput:
        """Executes combined Rule Gatekeeper and LLM Decision synthesis."""
        t_start = time.time()
        # 1. Evaluate Deterministic Rules first
        rule_result: RuleEvaluationResult = rule_engine.evaluate(
            content_risk, url_risk, auth_risk, retrieved_evidence, fused_evidence,
            subject=subject, sender=sender
        )

        # 2. Build Multi-Agent Dossier for LLM
        dossier = {
            "email_subject": subject,
            "sender_address": sender,
            "content_risk_agent": {
                "risk_score": content_risk.risk_score,
                "risk_level": content_risk.risk_level,
                "intent": content_risk.intent,
                "detected_tactics": content_risk.detected_tactics,
                "impersonated_entity": content_risk.impersonated_entity,
                "psychological_triggers": content_risk.psychological_triggers,
                "suspicious_quotes": content_risk.suspicious_quotes
            },
            "url_analysis_agent": {
                "risk_score": url_risk.url_risk_score,
                "risk_level": url_risk.risk_level,
                "url_count": url_risk.url_count,
                "malicious_urls": url_risk.malicious_urls,
                "detected_techniques": url_risk.detected_techniques
            },
            "header_auth_agent": {
                "risk_score": auth_risk.auth_risk_score,
                "risk_level": auth_risk.risk_level,
                "spf": auth_risk.spf_status,
                "dkim": auth_risk.dkim_status,
                "dmarc": auth_risk.dmarc_status,
                "alignment": auth_risk.alignment_status,
                "display_name_spoofed": auth_risk.display_name_spoofed,
                "anomalies": auth_risk.auth_anomalies
            },
            "threat_intel_rag": {
                "matched_threat_title": retrieved_evidence.matched_threats[0].title if retrieved_evidence.matched_threats else "None",
                "mitre_id": retrieved_evidence.matched_threats[0].mitre_id if retrieved_evidence.matched_threats else "None",
                "similarity_score": retrieved_evidence.top_similarity_score,
                "summary": retrieved_evidence.threat_intel_summary
            },
            "evidence_fusion": {
                "composite_risk_score": fused_evidence.fused_composite_risk_score,
                "corroborations": fused_evidence.corroborating_findings,
                "contradictions": fused_evidence.contradicting_findings
            },
            "deterministic_rule_engine": {
                "has_override": rule_result.has_hard_override,
                "override_verdict": rule_result.override_verdict,
                "triggered_rules": [r.rule_name for r in rule_result.triggered_rules]
            }
        }

        user_prompt = f"MULTI-AGENT THREAT DOSSIER:\n{json.dumps(dossier, indent=2)}"

        # 3. Query LLM Decision Agent
        llm_decision = llm_client.query_json(self.SYSTEM_PROMPT, user_prompt, temperature=0.1)
        llm_meta = getattr(llm_client, "last_telemetry", {})

        # 4. Integrate Rule Override and Form Final Verdict
        if llm_decision and "verdict" in llm_decision:
            used_llm = True
            fallback_used = False
            json_status = "SUCCESS"
            model_used = llm_meta.get("model", "llm")
            verdict = llm_decision.get("verdict", "SUSPICIOUS").upper()
            if verdict not in ["SAFE", "SUSPICIOUS", "PHISHING"]:
                verdict = "SUSPICIOUS"
                
            risk_score = float(llm_decision.get("risk_score", fused_evidence.fused_composite_risk_score))
            confidence = float(llm_decision.get("confidence_score", 90.0))
            category = str(llm_decision.get("threat_category", "Threat Assessment"))
            summary = str(llm_decision.get("executive_summary", ""))
            indicators = llm_decision.get("key_threat_indicators", [])
            soc_analysis = str(llm_decision.get("detailed_soc_analysis", ""))
            playbook = llm_decision.get("remediation_playbook", [])
        else:
            used_llm = False
            fallback_used = True
            json_status = llm_meta.get("json_parse_status", "SKIPPED")
            if json_status not in ["FAILED", "SUCCESS"]:
                json_status = "SKIPPED"
            model_used = "heuristic_rule_synthesizer"
            # Fallback Rule-based decision synthesis
            verdict, risk_score, confidence, category, summary, indicators, soc_analysis, playbook = self._heuristic_decision(
                content_risk, url_risk, auth_risk, retrieved_evidence, fused_evidence
            )

        # Apply Hard Gatekeeper Override if present
        if rule_result.has_hard_override and rule_result.override_verdict:
            verdict = rule_result.override_verdict
            if verdict == "PHISHING":
                risk_score = max(85.0, risk_score)
                confidence = max(95.0, confidence)
            elif verdict == "SAFE":
                risk_score = min(15.0, risk_score)
                confidence = max(95.0, confidence)

        latency_ms = round((time.time() - t_start) * 1000, 2)
        log_agent_metric(
            agent="Legacy Decision Engine Agent",
            latency_ms=latency_ms,
            score=round(risk_score, 1),
            used_llm=used_llm,
            fallback_used=fallback_used,
            json_parse_status=json_status,
            model=model_used,
            details=f"Verdict: {verdict}, Conf: {confidence}%, Category: {category}"
        )

        return FinalDecisionOutput(
            verdict=verdict,
            risk_score=round(risk_score, 1),
            confidence_score=round(confidence, 1),
            threat_category=category,
            executive_summary=summary,
            key_threat_indicators=indicators if indicators else self._default_indicators(content_risk, url_risk, auth_risk),
            detailed_soc_analysis=soc_analysis,
            remediation_playbook=playbook if playbook else self._default_playbook(verdict),
            rule_overrides_applied=rule_result.has_hard_override,
            triggered_rules=rule_result.triggered_rules,
            decision_engine_mode="Rule Gatekeeper + LLM Reasoning Agent"
        )

    def _heuristic_decision(
        self,
        content_risk: ContentRiskOutput,
        url_risk: URLRiskOutput,
        auth_risk: AuthRiskOutput,
        retrieved_evidence: RetrievedEvidence,
        fused_evidence: FusedEvidence
    ):
        composite = fused_evidence.fused_composite_risk_score
        if composite >= 65.0 or url_risk.url_risk_score >= 0.70 or auth_risk.auth_risk_score >= 0.70:
            verdict = "PHISHING"
            category = "High-Confidence Phishing Attack"
            confidence = 94.0
            summary = "The analyzed email has been identified as a malicious phishing threat attempting credential harvesting or brand spoofing."
            analysis = (
                f"Multi-agent evaluation detected critical threat indicators across content (Score: {int(content_risk.risk_score*100)}%), "
                f"URL forensics (Score: {int(url_risk.url_risk_score*100)}%), and authentication headers (Score: {int(auth_risk.auth_risk_score*100)}%). "
                f"Threat Intel matched '{retrieved_evidence.threat_intel_summary}'."
            )
            playbook = [
                "Block sender domain and IP on email security gateway.",
                "Submit all flagged URLs to enterprise firewall and web filter blocklists.",
                "Purge matching email messages from all user inboxes across the organization.",
                "If recipient interacted, immediately revoke active SSO sessions and reset credentials."
            ]
        elif composite >= 35.0 or content_risk.risk_score >= 0.40 or url_risk.url_risk_score >= 0.35:
            verdict = "SUSPICIOUS"
            category = "Suspicious Pretext / Unverified Communication"
            confidence = 82.0
            summary = "The email exhibits elevated risk markers such as urgent psychological triggers, tracking URLs, or incomplete authentication."
            analysis = (
                f"Fused risk score evaluated at {composite}/100. Senders failed to provide definitive trusted cryptographic alignment "
                "or exhibited marketing/social engineering pressure tactics."
            )
            playbook = [
                "Treat links and attachments with caution; do not enter credentials.",
                "Verify legitimacy via out-of-band communication with sender.",
                "Tag email header with [SUSPICIOUS EMAIL] advisory banner for user awareness."
            ]
        else:
            verdict = "SAFE"
            category = "Verified Legitimate Communication"
            confidence = 96.0
            summary = "The email passes all multi-agent security checks with valid domain authentication and clean reputation."
            analysis = (
                "Header authentication verified with aligned SPF/DKIM/DMARC records. "
                "All embedded URLs link to established reputable domains and content exhibits benign intent."
            )
            playbook = [
                "No remediation required. Deliver normally to user inbox."
            ]

        indicators = self._default_indicators(content_risk, url_risk, auth_risk)
        return verdict, composite, confidence, category, summary, indicators, analysis, playbook

    def _default_indicators(self, c: ContentRiskOutput, u: URLRiskOutput, a: AuthRiskOutput) -> List[str]:
        indicators = []
        if c.detected_tactics:
            indicators.extend(c.detected_tactics[:2])
        if u.detected_techniques:
            indicators.extend(u.detected_techniques[:2])
        if a.auth_anomalies:
            indicators.extend(a.auth_anomalies[:2])
        if not indicators:
            indicators = ["Cryptographic Authentication Verified", "Reputable Domain Reputation", "No Malicious Indicators"]
        return indicators

    def _default_playbook(self, verdict: str) -> List[str]:
        if verdict == "PHISHING":
            return [
                "Quarantine email immediately.",
                "Block sender and URLs on perimeter firewalls.",
                "Force credential rotation if links were accessed."
            ]
        elif verdict == "SUSPICIOUS":
            return [
                "Do not click unverified links.",
                "Verify sender identity via secondary channel."
            ]
        return ["Safe to open."]

decision_engine = DecisionEngine()
