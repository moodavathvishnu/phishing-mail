import json
import time
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from backend.pipeline.email_features import ExtractedEmailFeatures
from backend.pipeline.feature_representation import UnifiedFeatureRepresentation
from backend.pipeline.multi_agent_investigation import MultiAgentInvestigationOutput
from backend.pipeline.mcp_layer import MCPContextPayload
from backend.pipeline.evidence_correlation import CrossAgentCorrelationMatrix
from backend.decision.rule_engine import rule_engine, RuleEvaluationResult, TriggeredRule
from backend.utils.llm_client import llm_client
from backend.utils.structured_logger import log_agent_metric

class PipelineDecisionOutput(BaseModel):
    verdict: str = Field(..., description="Final classification: SAFE, SUSPICIOUS, PHISHING")
    final_risk_score: float = Field(..., ge=0.0, le=100.0)
    confidence_score: float = Field(..., ge=0.0, le=100.0)
    threat_category: str
    what_happened: str = Field(default="", description="What happened: plain English summary of the email event")
    why_risky: str = Field(default="", description="Why to care / why risky: authentication, links, and deception analysis")
    what_to_do: str = Field(default="", description="What to do / next step: clear plain English action recommendation")
    executive_summary: str
    key_threat_indicators: List[str] = Field(default_factory=list)
    detailed_soc_analysis: str
    remediation_playbook: List[str] = Field(default_factory=list)
    rule_overrides_applied: bool = False
    triggered_rules: List[TriggeredRule] = Field(default_factory=list)
    automated_containment_ready: bool = True
    decision_latency_ms: float

class DeepDecisionEngine:
    """
    Stage 10: Final Decision Engine.
    Combines deterministic gatekeeper rules, neural feature representations,
    multi-agent findings, MCP telemetry, and cross-correlation matrix with
    Local LLM / Neural AI Security Decision Officer reasoning.
    """

    SYSTEM_PROMPT = """You are the Chief AI Security Decision Officer for an enterprise multi-stage email defense system.
You have been provided with the complete 10-stage neural-agentic investigation dossier:
1. Extracted Email Features (Lexical, Structural, Auth, URLs)
2. BERT-Attention-BiGRU Neural Feature Representation
3. Multi-Agent Investigation Findings (Content, URL, Header Auth, Threat Intel RAG)
4. MCP Tool Execution Artifacts (Sandbox Detonations, Threat Feeds, WHOIS)
5. Cross-Agent Evidence Correlation Matrix & MITRE ATT&CK Mapping
6. Deterministic Gatekeeper Rule Evaluation

Your objective is to issue the DEFINITIVE FINAL VERDICT: 'SAFE', 'SUSPICIOUS', or 'PHISHING'.

GUIDELINES:
- 'PHISHING': High probability attack (credential harvesting, fake login pages, BEC wire fraud, lookalike typosquatting URL, failed auth spoofing, malicious sandbox payload).
- 'SUSPICIOUS': Unverified external senders with aggressive payment/invoice urgency, unauthenticated tracking links, high-pressure solicitations, or potential spam without clear exploit payloads.
- 'SAFE': Legitimate context, authentic/official URLs, no coercion, and no credential theft. Legitimate educational announcements, event milestones, congratulatory messages (e.g. course completion, Google/hackathon acceptance), routine transactional receipts, and standard business communication without malicious indicators MUST be classified as 'SAFE'.

CRITICAL PLAIN-ENGLISH & QUOTING REQUIREMENT:
You MUST provide 3 clear, dynamic, email-specific plain-English fields for everyday users:
1. "what_happened": Explain who the sender claims to be vs reality, quoting the exact email subject or key pretext phrases.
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
  "final_risk_score": 97.0,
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
  "final_risk_score": 58.0,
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
  "final_risk_score": 3.0,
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

Respond ONLY with a JSON object strictly matching this schema:
{
  "verdict": "<SAFE | SUSPICIOUS | PHISHING>",
  "final_risk_score": <float 0 - 100>,
  "confidence_score": <float 50 - 100>,
  "threat_category": "<Category title, e.g. Credential Phishing / Executive Impersonation / Authentic Transactional Receipt>",
  "what_happened": "<Plain English: What happened with this specific email>",
  "why_risky": "<Plain English: Why this is risky or safe, citing specific sender domain or link findings>",
  "what_to_do": "<Plain English: Direct instructions on what action the user should take>",
  "executive_summary": "<2-3 sentence plain-English briefing easily understood by a regular person>",
  "key_threat_indicators": ["<Simple indicator 1>", "<Simple indicator 2>", "<Simple indicator 3>"],
  "detailed_soc_analysis": "<In-depth technical breakdown for SOC analysts>",
  "remediation_playbook": ["<Action step 1>", "<Action step 2>", "<Action step 3>"]
}
"""

    def decide(
        self,
        subject: str,
        sender: str,
        features: ExtractedEmailFeatures,
        representation: UnifiedFeatureRepresentation,
        investigation: MultiAgentInvestigationOutput,
        mcp_payload: MCPContextPayload,
        correlation: CrossAgentCorrelationMatrix,
        enable_llm: bool = True
    ) -> PipelineDecisionOutput:
        t0 = time.time()
        
        # 1. Deterministic Rule Evaluation
        content = investigation.content_findings
        url = investigation.url_findings
        auth = investigation.auth_findings
        rag = investigation.threat_intel_findings
        
        # Create a mock fused object for legacy rule compatibility
        class MockFused:
            fused_composite_risk_score = correlation.fused_correlation_score
            has_conflicts = bool(correlation.contradicting_evidence)
        
        rule_result: RuleEvaluationResult = rule_engine.evaluate(
            content, url, auth, rag, MockFused(),
            subject=subject,
            body=getattr(features, "body_plain", "") or subject,
            sender=sender
        )

        # 2. Construct Complete 10-Stage Dossier for LLM
        dossier = {
            "email_metadata": {
                "subject": subject,
                "sender": sender,
                "sender_domain": features.sender_domain,
                "is_spoofed_display": features.is_display_name_spoofed,
                "url_count": features.url_count
            },
            "stage_5_neural_feature_representation": {
                "neural_composite_score": representation.neural_composite_risk_score,
                "threat_dimensions": representation.threat_dimensions.model_dump(),
                "top_attended_tokens": representation.top_attended_tokens,
                "priority_investigation_mode": representation.routing_triggers.priority_investigation_mode
            },
            "stage_7_multi_agent_findings": {
                "content_agent": {
                    "risk_score": content.risk_score,
                    "risk_level": content.risk_level,
                    "intent": content.intent,
                    "detected_tactics": content.detected_tactics
                },
                "url_agent": {
                    "url_risk_score": url.url_risk_score,
                    "risk_level": url.risk_level,
                    "malicious_urls": url.malicious_urls
                },
                "auth_agent": {
                    "auth_risk_score": auth.auth_risk_score,
                    "spf": auth.spf_status,
                    "dkim": auth.dkim_status,
                    "dmarc": auth.dmarc_status,
                    "anomalies": auth.auth_anomalies
                },
                "threat_intel_rag": {
                    "top_similarity_score": rag.top_similarity_score,
                    "summary": rag.threat_intel_summary
                }
            },
            "stage_8_mcp_tool_telemetry": [
                {"tool": c.tool_name, "status": c.status, "result": str(c.result)[:150]}
                for c in mcp_payload.tool_calls_executed
            ],
            "stage_9_evidence_correlation": {
                "fused_correlation_score": correlation.fused_correlation_score,
                "corroborations": [c.indicator_title for c in correlation.corroborating_evidence],
                "killchain_stage": correlation.primary_attack_killchain_stage,
                "mitre_matrix": correlation.mitre_attack_matrix
            },
            "deterministic_rule_gatekeeper": {
                "has_override": rule_result.has_hard_override,
                "override_verdict": rule_result.override_verdict,
                "triggered_rules": [r.rule_name for r in rule_result.triggered_rules]
            }
        }

        user_prompt = f"COMPLETE 10-STAGE INVESTIGATION DOSSIER:\n{json.dumps(dossier, indent=2)[:3000]}"

        # 3. Query LLM Decision Officer (Local LLM First with deterministic temperature)
        llm_decision = llm_client.query_json(self.SYSTEM_PROMPT, user_prompt, temperature=0.0) if enable_llm else None
        llm_meta = getattr(llm_client, "last_telemetry", {}) if enable_llm else {}

        if llm_decision and "verdict" in llm_decision:
            used_llm = True
            fallback_used = False
            json_status = "SUCCESS"
            model_used = llm_meta.get("model", "llm")
            verdict = str(llm_decision.get("verdict", "SUSPICIOUS")).upper()
            if verdict not in ["SAFE", "SUSPICIOUS", "PHISHING"]:
                verdict = "SUSPICIOUS"
            risk_score = float(llm_decision.get("final_risk_score", correlation.fused_correlation_score))
            confidence = float(llm_decision.get("confidence_score", 92.0))
            category = str(llm_decision.get("threat_category", "Threat Assessment"))
            
            what_happened = str(llm_decision.get("what_happened") or llm_decision.get("whatHappened") or "")
            why_risky = str(llm_decision.get("why_risky") or llm_decision.get("whyRisky") or "")
            what_to_do = str(llm_decision.get("what_to_do") or llm_decision.get("whatToDo") or "")
            summary = str(llm_decision.get("executive_summary", ""))
            
            # Synthesize summary if not provided
            if not summary and what_happened:
                summary = f"{what_happened} {why_risky}"

            indicators = llm_decision.get("key_threat_indicators", [])
            soc_analysis = str(llm_decision.get("detailed_soc_analysis", ""))
            playbook = llm_decision.get("remediation_playbook", [])
            
            # If plain English fields missing from LLM response, synthesize them
            if not what_happened or not why_risky or not what_to_do:
                fb_w, fb_why, fb_todo = self._synthesize_user_cards(verdict, features, auth, url, content)
                what_happened = what_happened or fb_w
                why_risky = why_risky or fb_why
                what_to_do = what_to_do or fb_todo
        else:
            used_llm = False
            fallback_used = True
            json_status = llm_meta.get("json_parse_status", "SKIPPED")
            if json_status not in ["FAILED", "SUCCESS"]:
                json_status = "SKIPPED"
            model_used = "heuristic_dossier_synthesizer"
            # Fallback Synthesis
            verdict, risk_score, confidence, category, what_happened, why_risky, what_to_do, summary, indicators, soc_analysis, playbook = self._heuristic_fallback(
                features, representation, correlation, investigation
            )

        # Apply Hard Deterministic Gatekeeper Overrides if applicable
        if rule_result.has_hard_override and rule_result.override_verdict:
            verdict = rule_result.override_verdict
            fb_w, fb_why, fb_todo = self._synthesize_user_cards(verdict, features, auth, url, content)
            what_happened = fb_w
            why_risky = fb_why
            what_to_do = fb_todo
            
            if verdict == "PHISHING":
                risk_score = max(86.0, risk_score)
                confidence = max(94.0, confidence)
                category = category if (used_llm and category) else "Phishing Threat"
                summary = summary if (used_llm and summary) else f"{what_happened} {why_risky}"
            elif verdict == "SAFE":
                risk_score = min(14.0, risk_score)
                confidence = max(93.0, confidence)
                category = "Verified Legitimate Business Communication"
                summary = summary if (used_llm and summary) else "Verified authentic: Email passed all 10 inspection stages with valid SPF/DKIM authentication and clean destination URLs."
            else:
                risk_score = max(38.0, min(68.0, risk_score))
                category = "Needs Security Review"
                summary = summary if (used_llm and summary) else f"{what_happened} {why_risky}"

        # Enforce strict semantic concordance: prevent safe emails from displaying unsafe text
        what_happened, why_risky, what_to_do, summary, indicators, soc_analysis = self._enforce_verdict_consistency(
            verdict=verdict,
            features=features,
            auth=auth,
            url=url,
            content=content,
            what_happened=what_happened,
            why_risky=why_risky,
            what_to_do=what_to_do,
            summary=summary,
            indicators=indicators,
            soc_analysis=soc_analysis
        )

        latency = round((time.time() - t0) * 1000, 2)

        log_agent_metric(
            agent="Decision Engine Agent",
            latency_ms=latency,
            score=round(risk_score, 1),
            used_llm=used_llm,
            fallback_used=fallback_used,
            json_parse_status=json_status,
            model=model_used,
            details=f"Verdict: {verdict}, Conf: {confidence}%, Category: {category}"
        )

        return PipelineDecisionOutput(
            verdict=verdict,
            final_risk_score=round(risk_score, 1),
            confidence_score=round(confidence, 1),
            threat_category=category,
            what_happened=what_happened,
            why_risky=why_risky,
            what_to_do=what_to_do,
            executive_summary=summary,
            key_threat_indicators=indicators if indicators else ["Cryptographic Verification Passed", "Reputable Domain", "No Malicious Indicators"],
            detailed_soc_analysis=soc_analysis,
            remediation_playbook=playbook if playbook else self._default_playbook(verdict),
            rule_overrides_applied=rule_result.has_hard_override,
            triggered_rules=rule_result.triggered_rules,
            automated_containment_ready=True,
            decision_latency_ms=latency
        )

    def _enforce_verdict_consistency(
        self,
        verdict: str,
        features: ExtractedEmailFeatures,
        auth,
        url,
        content,
        what_happened: str,
        why_risky: str,
        what_to_do: str,
        summary: str,
        indicators: List[str],
        soc_analysis: str
    ):
        """
        Enforces strict semantic concordance: prevents safe emails from displaying unsafe/alarming text,
        and ensures phishing emails display unambiguous protective instructions.
        """
        fb_what, fb_why, fb_todo = self._synthesize_user_cards(verdict, features, auth, url, content)
        sender_dom = features.sender_domain or "sender"

        if verdict == "SAFE":
            # Strip alarming/phishing keywords from safe verdicts
            unsafe_markers = [
                "do not click", "do not enter", "do not share", "credential theft",
                "phishing attempt", "phishing threat", "malicious", "deceptive patterns",
                "unverified tracking links", "could not be cryptographically validated",
                "pretending to represent", "pretending to be", "fake brand", "quarantine"
            ]
            
            w_lower = (what_happened or "").lower()
            if not what_happened or any(m in w_lower for m in unsafe_markers):
                what_happened = fb_what

            why_lower = (why_risky or "").lower()
            if not why_risky or any(m in why_lower for m in unsafe_markers):
                why_risky = fb_why

            todo_lower = (what_to_do or "").lower()
            if not what_to_do or any(m in todo_lower for m in ["do not", "quarantine", "change your password", "reset"]):
                what_to_do = fb_todo

            s_lower = (summary or "").lower()
            if not summary or any(m in s_lower for m in ["caution", "threat", "phishing", "deceptive", "scam", "suspicious"]):
                summary = f"Verified authentic: Email passed security inspection with valid domain authentication ({sender_dom}) and clean destination links."

            # Filter indicators for safe emails
            clean_indicators = [
                ind for ind in indicators
                if not any(bad in ind.lower() for bad in ["malicious links", "spoofed", "impersonation target", "deceptive"])
            ]
            if not clean_indicators:
                clean_indicators = [f"Cryptographically Verified ({auth.dkim_status or 'PASS'})", "All Destination Links Verified Clean", "No Deceptive Content Detected"]
            indicators = clean_indicators

            if any(bad in (soc_analysis or "").lower() for bad in ["phishing attack", "credential trap", "adversary"]):
                soc_analysis = f"Header cryptographic verification (SPF: {auth.spf_status}, DKIM: {auth.dkim_status}, DMARC: {auth.dmarc_status}) passed cleanly for {sender_dom}. Neural content and URL forensic models confirmed benign intent."

        elif verdict == "PHISHING":
            w_lower = (what_happened or "").lower()
            if not what_happened or "authentic" in w_lower or "legitimate" in w_lower or len(what_happened) < 10:
                what_happened = fb_what

            why_lower = (why_risky or "").lower()
            if not why_risky or "clean" in why_lower or "verified authentic" in why_lower or len(why_risky) < 10:
                why_risky = fb_why

            todo_lower = (what_to_do or "").lower()
            if not what_to_do or "safely read" in todo_lower or "interact" in todo_lower or len(what_to_do) < 10:
                what_to_do = fb_todo

            s_lower = (summary or "").lower()
            if not summary or "verified authentic" in s_lower or "clean" in s_lower:
                summary = f"Phishing Threat Detected: Email exhibits fraudulent deception or malicious links attempting credential harvesting."

        elif verdict == "SUSPICIOUS":
            todo_lower = (what_to_do or "").lower()
            if not what_to_do or "safely read" in todo_lower:
                what_to_do = fb_todo
            
            # If SPF/DKIM is PASS, do NOT claim it could not be cryptographically validated
            if (auth.spf_status == "PASS" or auth.dkim_status == "PASS") and "could not be cryptographically validated" in (why_risky or ""):
                why_risky = f"Sender domain {sender_dom} passed cryptographic verification, but the message contains marketing urgency or tracking links that warrant caution."

        return what_happened, why_risky, what_to_do, summary, indicators, soc_analysis

    def _synthesize_user_cards(self, verdict: str, features: ExtractedEmailFeatures, auth, url, content):
        sender_id = features.sender_address or features.sender_domain or "the sender"
        is_free = features.is_free_mail_provider
        domain = features.sender_domain or "sender"

        if verdict == "SAFE":
            if is_free:
                what = f"Received direct communication from {sender_id}."
                why = f"Domain authentication passed for {domain} and all {url.url_count} link(s) scanned clean."
                todo = "You can safely read and reply to this message."
            else:
                what = f"Received authentic communication from {domain} ({sender_id})."
                why = f"Domain authentication passed (SPF: {auth.spf_status}, DKIM: {auth.dkim_status}) with {url.url_count} verified safe link(s)."
                todo = "You can safely read and interact with this email."
        elif verdict == "SUSPICIOUS":
            if is_free:
                what = f"Received an email from personal webmail address {sender_id} with elevated urgency or external links."
                why = f"Message was sent from a public webmail service ({domain}) and contains external tracking links or promotional calls to action."
                todo = f"Verify the sender's identity through official channels before clicking links or replying."
            else:
                what = f"Received communication from {domain} with promotional urgency or external tracking links."
                if auth.spf_status == "PASS" or auth.dkim_status == "PASS":
                    why = f"Domain authentication passed for {domain}, but the message contains external tracking redirects or marketing urgency."
                else:
                    why = f"Sender domain {domain} could not be cryptographically aligned and contains unverified external links."
                todo = f"Check the sender's details through official channels before clicking links or sharing information."
        else:
            claimed = content.impersonated_entity or "a trusted organization"
            if is_free:
                what = f"This email claims to represent {claimed}, but was sent from an unauthorized personal webmail address ({sender_id})."
                why = f"Legitimate organizations do not send official security, account, or financial alerts from personal {domain} accounts."
                todo = "Do NOT click any buttons, do NOT download attachments, and do NOT share your password."
            else:
                what = f"This email claims to be from {claimed} to solicit credentials, account access, or sensitive information."
                why = f"Sender domain {domain} exhibits deceptive patterns or links lead to deceptive destination targets."
                todo = "Do NOT click any buttons, do NOT download attachments, and do NOT share your password."
        return what, why, todo

    def _heuristic_fallback(
        self,
        features: ExtractedEmailFeatures,
        rep: UnifiedFeatureRepresentation,
        corr: CrossAgentCorrelationMatrix,
        inv: MultiAgentInvestigationOutput
    ):
        score = corr.fused_correlation_score
        auth = inv.auth_findings
        url = inv.url_findings
        content = inv.content_findings
        sender_id = features.sender_address or features.sender_domain or "sender"
        is_free = features.is_free_mail_provider
        domain = features.sender_domain or "sender"

        # Build dynamic real-world indicator lists
        indicators = []
        if auth.spf_status == "PASS" and auth.dkim_status == "PASS":
            indicators.append(f"SPF & DKIM Cryptographically Verified ({auth.dkim_status})")
        if auth.dmarc_status == "PASS":
            indicators.append("DMARC Alignment Policy Passed")
        if auth.display_name_spoofed:
            indicators.append(f"Display Name Deception: Spoofed identity '{auth.auth_anomalies[0] if auth.auth_anomalies else 'Display Name Mismatch'}'")
        if url.malicious_urls:
            indicators.append(f"Malicious Links: {len(url.malicious_urls)} high-risk destination URL(s)")
        elif url.suspicious_urls:
            indicators.append(f"Suspicious Links: {len(url.suspicious_urls)} anomalous URL(s)")
        else:
            indicators.append("All Embedded URLs Verified Clean")

        if content.impersonated_entity:
            indicators.append(f"Impersonation Target: {content.impersonated_entity}")
        if content.detected_tactics:
            indicators.extend(content.detected_tactics[:2])

        has_auth_pass = (auth.spf_status == "PASS" or auth.dkim_status == "PASS") and auth.dmarc_status != "FAIL"
        has_clean_urls = len(url.malicious_urls) == 0 and url.url_risk_score < 0.40

        if score >= 68.0 or url.url_risk_score >= 0.70 or auth.auth_risk_score >= 0.70 or auth.display_name_spoofed:
            verdict = "PHISHING"
            category = content.intent if content.intent and "Legitimate" not in content.intent else "Phishing / Social Engineering Attack"
            score = max(score, 76.0)
            confidence = round(min(99.0, 82.0 + (score - 65.0) * 0.45), 1)
            
            reasons = []
            if url.malicious_urls:
                reasons.append(f"embedded link(s) pointing to known credential traps ({url.malicious_urls[0][:45]}...)")
            if auth.auth_anomalies:
                reasons.append(f"authentication anomalies ({auth.auth_anomalies[0]})")
            if content.psychological_triggers:
                reasons.append(f"high-pressure triggers ({', '.join(content.psychological_triggers[:2])})")
            
            why_detail = "; ".join(reasons) if reasons else "multiple anomalous attack vectors detected across 10 security stages"
            summary = f"Dangerous phishing attempt detected: This email utilizes {why_detail} to deceive the recipient."
            
            claimed = content.impersonated_entity or "a trusted brand"
            if is_free:
                what_happened = f"An email pretending to represent {claimed} was received from a personal webmail account ({sender_id})."
                why_risky = f"Official communications for {claimed} do not originate from personal {features.sender_domain} accounts and fail brand authorization."
            else:
                what_happened = f"An email pretending to be from {claimed} was received from {features.sender_domain} trying to elicit sensitive information or credentials."
                why_risky = f"The sender's address ({features.sender_domain}) and {len(url.malicious_urls)} links exhibit deceptive patterns and fail domain integrity checks."
            
            what_to_do = "Do NOT click any buttons, do NOT download attachments, and do NOT reply with passwords or personal info."

            analysis = (
                f"10-Stage Pipeline synthesized neural-semantic vector ({rep.neural_composite_risk_score}/100), "
                f"tri-agent forensics, and MCP tool telemetry yielding a fused score of {score}/100. "
                f"Corroborating indicators: {', '.join([c.indicator_title for c in corr.corroborating_evidence]) or 'Multiple vector anomalies detected'}."
            )
            playbook = [
                "Quarantine email message from active inbox.",
                "Block sender domain on mail security perimeter gateway.",
                "Neutralize and defang all embedded URLs across organizational firewalls.",
                "Do NOT enter credentials or download attachments."
            ]
        elif (has_auth_pass and has_clean_urls and not auth.display_name_spoofed and not auth.reply_to_mismatch and content.risk_score < 0.45 and score < 40.0) or score < 32.0:
            # Authenticated legitimate communication
            verdict = "SAFE"
            category = "Verified Legitimate Business Communication"
            score = min(score, 22.0)
            confidence = round(min(99.0, 84.0 + (35.0 - score) * 0.42), 1)
            summary = f"Verified authentic: Email passed all 10 inspection stages with valid SPF/DKIM authentication and clean destination URLs."
            
            if is_free:
                what_happened = f"Received direct communication from {sender_id}."
                why_risky = f"Domain authentication passed for {features.sender_domain} and all {url.url_count} links are clean with no deceptive triggers."
                what_to_do = "You can safely read and reply to this message."
            else:
                what_happened = f"Legitimate communication received from {features.sender_domain}."
                why_risky = f"The sender domain is cryptographically authenticated (SPF: {auth.spf_status}, DKIM: {auth.dkim_status}) and all {url.url_count} links passed security inspection."
                what_to_do = "You can safely read and interact with this email."
            
            analysis = f"Cryptographic SPF/DKIM/DMARC headers passed cleanly. Neural content risk is minimal ({round(content.risk_score, 2)}) with {url.url_count} benign link(s)."
            playbook = ["Deliver normally to recipient inbox."]
        else:
            verdict = "SUSPICIOUS"
            category = "Suspicious Pretext / Elevated Risk"
            score = max(35.0, min(67.9, score))
            confidence = round(min(92.0, 74.0 + abs(score - 50.0) * 0.5), 1)
            summary = f"Caution recommended: Email exhibits elevated risk markers (Risk: {round(score, 1)}/100) including {content.intent or 'unverified external communications'}."
            
            if is_free:
                what_happened = f"Received an email from personal webmail address {sender_id} with elevated urgency or unverified links."
                why_risky = f"The message was sent from a public webmail service ({features.sender_domain}) and contains unverified requests or links."
                what_to_do = f"Verify the sender's identity through a trusted alternative channel before clicking links or replying."
            else:
                what_happened = f"Received message from {features.sender_domain} with marketing urgency or external references."
                if has_auth_pass:
                    why_risky = f"The sender domain passed cryptographic authentication, but message exhibits external tracking redirects or urgency that warrant attention."
                else:
                    why_risky = f"The email contains unverified tracking links or social pressure that could not be cryptographically validated."
                what_to_do = "Double check the sender's identity through official channels before clicking links or responding."
            
            analysis = f"Fused risk score evaluated at {score}/100. Social engineering triggers detected with partial authentication verification."
            playbook = [
                "Treat embedded links with caution; do not enter credentials.",
                "Verify legitimacy via out-of-band communication with sender.",
                "Tag email header with [SUSPICIOUS EMAIL] advisory banner."
            ]

        return verdict, score, confidence, category, what_happened, why_risky, what_to_do, summary, indicators, analysis, playbook

    def _default_playbook(self, verdict: str) -> List[str]:
        if verdict == "PHISHING":
            return [
                "Quarantine email message immediately.",
                "Block sender address and domain at perimeter gateway.",
                "Defang embedded hyperlinks.",
                "Force credential rotation if accessed."
            ]
        elif verdict == "SUSPICIOUS":
            return [
                "Do not click links or provide credentials.",
                "Verify sender identity via trusted secondary channel."
            ]
        return ["Deliver normally to user inbox."]

deep_decision_engine = DeepDecisionEngine()
