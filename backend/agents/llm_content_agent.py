import re
import time
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.utils.llm_client import llm_client
from backend.utils.structured_logger import log_agent_metric
from backend.models.bert_semantic_model import bert_semantic_model, BERTSemanticResult

class ContentRiskOutput(BaseModel):
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Content risk score from 0.0 (safe) to 1.0 (highly malicious)")
    risk_level: str = Field(..., description="Risk category: LOW, MEDIUM, HIGH, CRITICAL")
    intent: str = Field(..., description="Inferred sender intent (e.g., Credential Harvesting, BEC Wire, Legitimate)")
    detected_tactics: List[str] = Field(default_factory=list, description="Phishing tactics identified in content")
    impersonated_entity: Optional[str] = Field(None, description="Organization or persona impersonated")
    psychological_triggers: List[str] = Field(default_factory=list, description="Psychological triggers detected")
    suspicious_quotes: List[str] = Field(default_factory=list, description="Exact suspicious quotes from text")
    reasoning_summary: str = Field(..., description="Concise explanation of content analysis")
    bert_score: float = Field(0.05, description="Auxiliary BERT Contextual NLP Risk Score")
    agent_name: str = "LLM Content Agent"

class LLMContentAgent:
    """
    Sub-Agent specializing in deep psychological, semantic, and linguistic
    analysis of the email subject and body content.
    """
    
    SYSTEM_PROMPT = """You are an elite Cybersecurity Email Content Threat Analyst.
Analyze the provided email subject, sender, and body for social engineering, psychological coercion, credential harvesting, brand impersonation, and pretexting.

EVALUATION CRITERIA:
1. Urgency & Coercion (e.g. artificial deadlines, threat of account termination or legal action).
2. Call to Action / Credential Harvesting (e.g. prompts to verify credentials, update payment methods, or download attachments).
3. Pretexting & Impersonation (e.g. IT support, banking alerts, executive impersonation, delivery notices).
4. Generic Greetings & Linguistic Inconsistencies (e.g. 'Dear Customer', awkward grammar, atypical corporate phrasing).

CRITICAL REQUIREMENT - EVIDENCE-BASED QUOTING & CONTEXTUAL UNDERSTANDING:
1. Understand the Entire Context: Do NOT treat common words like "congratulations", "welcome", "google", or "updates" as manipulative simply because they appear.
   - An email saying "Congratulations on your registration / submission / course completion!" or mentioning Google/brand services is COMPLETELY LEGITIMATE unless it is accompanied by:
     a) Fake lottery or prize money claims demanding personal banking details or fee payments.
     b) Urgent threats of account suspension/lockout paired with suspicious login links.
     c) Deceptive sender impersonation.
   - If the email's context is positive, educational, transactional, or routine collaboration, it is SAFE / LOW risk.
2. Quote Exact Verbatim Phrases: For EVERY tactic identified in 'detected_tactics' or 'psychological_triggers', you MUST quote the EXACT, verbatim phrase from the email text into 'suspicious_quotes'.
   - NEVER paraphrase or invent text.
   - If the email is benign and legitimate ('SAFE' / 'LOW' risk), 'suspicious_quotes' MUST be empty: [].

FEW-SHOT EXAMPLES:

--- Example 1: PHISHING (Credential Harvesting & Impersonation) ---
Input:
Subject: [Urgent Notice] Your Microsoft 365 Password Expires in 2 Hours
Sender: "Microsoft IT Helpdesk" <support@ms-support-update.com>
Body: Dear User, Your Microsoft Office 365 password will expire today. To retain access and prevent immediate suspension of your mailbox, you must verify your password now: http://login.ms-support-update.com/verify. Failure to do so within 2 hours will result in permanent account deactivation.

Output:
{
  "risk_score": 0.95,
  "risk_level": "CRITICAL",
  "intent": "Credential Harvesting",
  "detected_tactics": ["Brand Impersonation", "Credential Harvesting", "Artificial Urgency Pretext"],
  "impersonated_entity": "Microsoft 365",
  "psychological_triggers": ["Urgency", "Fear of Service Termination", "Authority"],
  "suspicious_quotes": [
    "Your Microsoft 365 Password Expires in 2 Hours",
    "prevent immediate suspension of your mailbox",
    "you must verify your password now",
    "Failure to do so within 2 hours will result in permanent account deactivation"
  ],
  "reasoning_summary": "High-risk credential harvesting attack impersonating Microsoft IT Helpdesk. Employs aggressive psychological coercion and artificial 2-hour deadline to force password entry on an unauthorized domain."
}

--- Example 2: SUSPICIOUS (Unsolicited Payment Urgency & Questionable Pretext) ---
Input:
Subject: Overdue Invoice INV-94821 - Final Notice
Sender: "Global Accounts Billing" <billing@secure-transact-portal.net>
Body: Attention Accounts Payable, We have not received payment for invoice INV-94821 due on 10/12. Please review the attached remittance instructions immediately to avoid collection fees. Remit wire transfer today to avoid escalation to our legal department.

Output:
{
  "risk_score": 0.58,
  "risk_level": "MEDIUM",
  "intent": "High-Pressure Financial Solicit / Invoice Fraud Pretext",
  "detected_tactics": ["Legal Escalation Pressure", "Unverified Invoice Pretext", "Urgent Wire Transfer Request"],
  "impersonated_entity": null,
  "psychological_triggers": ["Financial Pressure", "Intimidation", "Urgency"],
  "suspicious_quotes": [
    "Final Notice",
    "Please review the attached remittance instructions immediately to avoid collection fees",
    "Remit wire transfer today to avoid escalation to our legal department"
  ],
  "reasoning_summary": "Suspicious unsolicited billing notification utilizing aggressive legal threats and immediate wire transfer demands without authentic vendor relationship verification."
}

--- Example 3: SAFE (Legitimate Transactional Notification) ---
Input:
Subject: Your GitHub security alert: Dependabot updates available
Sender: "GitHub" <notifications@github.com>
Body: Hi octocat, Dependabot detected 1 vulnerable dependency in your repository octocat/hello-world. View the advisory and recommended upgrade pull request in your repository settings: https://github.com/octocat/hello-world/security. Thanks, The GitHub Team.

Output:
{
  "risk_score": 0.04,
  "risk_level": "LOW",
  "intent": "Legitimate Software Security Alert",
  "detected_tactics": [],
  "impersonated_entity": null,
  "psychological_triggers": [],
  "suspicious_quotes": [],
  "reasoning_summary": "Authentic transactional developer notification from GitHub with valid contextual repository references and standard informative tone."
}

--- Example 4: SAFE (Legitimate Congratulatory & Brand Announcement) ---
Input:
Subject: Congratulations on completing the Google Cloud Skills Challenge!
Sender: "Google Cloud Training" <training-noreply@google.com>
Body: Hi Alex, Congratulations! You have successfully completed the Google Cloud Skills Challenge on Vertex AI. Your badge has been awarded and is now accessible via your public profile at https://cloud.google.com/training. Keep building and learning with Google!

Output:
{
  "risk_score": 0.02,
  "risk_level": "LOW",
  "intent": "Legitimate Achievement Recognition",
  "detected_tactics": [],
  "impersonated_entity": null,
  "psychological_triggers": [],
  "suspicious_quotes": [],
  "reasoning_summary": "Authentic congratulatory milestone message from Google Cloud Training. Celebrates completed educational achievement with authentic domain links and zero credential or coercion triggers."
}

You MUST return a JSON object with this EXACT structure:
{
  "risk_score": <float between 0.0 (benign) and 1.0 (extreme threat)>,
  "risk_level": "<LOW | MEDIUM | HIGH | CRITICAL>",
  "intent": "<Concise intent, e.g. Credential Harvesting / Invoice Fraud / Legitimate Newsletter>",
  "detected_tactics": ["<Tactic 1>", "<Tactic 2>"],
  "impersonated_entity": "<Name of brand or persona impersonated, or null>",
  "psychological_triggers": ["<Trigger 1, e.g. Urgency, Fear, Authority>"],
  "suspicious_quotes": ["<Exact Quote 1 from email text>", "<Exact Quote 2 from email text>"],
  "reasoning_summary": "<2-3 sentence analytical summary of content risk findings>"
}
"""

    def _smart_truncate_body(self, body: str, max_chars: int = 3500) -> str:
        """
        Smart truncation preserving critical forensic elements:
        - Returns entire body if <= max_chars.
        - Otherwise preserves:
          1. Beginning paragraphs (salutation, opening pretext, urgent call to action) ~1,800 chars
          2. All extracted hyperlinks discovered in the body
          3. Ending paragraphs (signature, disclaimer, urgent footer notes) ~1,200 chars
        """
        if not body or len(body) <= max_chars:
            return body or ""

        url_pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
        urls = re.findall(url_pattern, body)
        unique_urls = list(dict.fromkeys(urls))[:15]
        urls_block = "\n".join([f"- {u}" for u in unique_urls]) if unique_urls else "None"

        head = body[:1800].rstrip()
        tail = body[-1200:].lstrip()

        return (
            f"{head}\n\n"
            f"[... Content truncated ({len(body)} chars total) - Omitted middle section ...]\n\n"
            f"EXTRACTED HYPERLINKS IN BODY:\n{urls_block}\n\n"
            f"{tail}"
        )

    def analyze(self, subject: str, body: str, sender: str = "", enable_llm: bool = True) -> ContentRiskOutput:
        """Executes LLM content risk analysis with BERT embedding verification and heuristic fallback."""
        t_start = time.time()
        bert_res: BERTSemanticResult = bert_semantic_model.evaluate_semantic_risk(subject, body, sender)

        llm_response = None
        llm_meta: Dict[str, Any] = {}
        if enable_llm:
            prepared_body = self._smart_truncate_body(body, max_chars=3500)
            user_prompt = f"""EMAIL SUBJECT:
{subject}

SENDER:
{sender}

EMAIL BODY:
{prepared_body}

INSTRUCTION: Analyze the email above for social engineering and phishing tactics. You MUST quote exact verbatim phrases into 'suspicious_quotes' for any tactics or coercion detected. Output strictly valid JSON.
"""
            # 1. Try LLM Inference
            llm_response = llm_client.query_json(self.SYSTEM_PROMPT, user_prompt, temperature=0.1)
            llm_meta = getattr(llm_client, "last_telemetry", {})
        
        if llm_response and "risk_score" in llm_response:
            try:
                score = float(llm_response.get("risk_score", 0.0))
                # Corroborate LLM score with BERT contextual probability
                combined_score = max(0.0, min(1.0, (score * 0.75) + (bert_res.bert_semantic_score * 0.25)))
                
                level = llm_response.get("risk_level", "LOW").upper()
                if combined_score >= 0.8:
                    level = "CRITICAL"
                elif combined_score >= 0.6:
                    level = "HIGH"
                elif combined_score >= 0.35:
                    level = "MEDIUM"
                else:
                    level = "LOW"
                    
                triggers = list(set(llm_response.get("psychological_triggers", []) + bert_res.extracted_triggers))
                
                output = ContentRiskOutput(
                    risk_score=round(combined_score, 3),
                    risk_level=level,
                    intent=str(llm_response.get("intent", bert_res.semantic_intent)),
                    detected_tactics=llm_response.get("detected_tactics", []),
                    impersonated_entity=llm_response.get("impersonated_entity"),
                    psychological_triggers=triggers,
                    suspicious_quotes=llm_response.get("suspicious_quotes", []),
                    reasoning_summary=str(llm_response.get("reasoning_summary", "Analyzed by LLM Agent.")),
                    bert_score=bert_res.bert_semantic_score
                )

                latency_ms = round((time.time() - t_start) * 1000, 2)
                log_agent_metric(
                    agent="Content Threat Agent",
                    latency_ms=latency_ms,
                    score=output.risk_score,
                    used_llm=True,
                    fallback_used=False,
                    json_parse_status="SUCCESS",
                    model=llm_meta.get("model", "llm"),
                    details=f"Level: {output.risk_level}, Intent: {output.intent}"
                )
                return output
            except Exception:
                pass
                
        # 2. Fallback Heuristic Analysis with BERT Integration
        heuristic_res = self._heuristic_analysis(subject, body, sender)
        heuristic_res.bert_score = bert_res.bert_semantic_score
        # Enhance heuristic with BERT score
        calibrated_score = max(0.0, min(1.0, (heuristic_res.risk_score * 0.70) + (bert_res.bert_semantic_score * 0.30)))
        heuristic_res.risk_score = round(calibrated_score, 3)

        latency_ms = round((time.time() - t_start) * 1000, 2)
        json_status = llm_meta.get("json_parse_status", "SKIPPED")
        if json_status not in ["FAILED", "SUCCESS"]:
            json_status = "SKIPPED"

        log_agent_metric(
            agent="Content Threat Agent",
            latency_ms=latency_ms,
            score=heuristic_res.risk_score,
            used_llm=False,
            fallback_used=True,
            json_parse_status=json_status,
            model=llm_meta.get("model") or "heuristic+bert",
            details=f"Level: {heuristic_res.risk_level}, Triggers: {len(heuristic_res.psychological_triggers)}"
        )
        return heuristic_res

    def _heuristic_analysis(self, subject: str, body: str, sender: str) -> ContentRiskOutput:
        """High-precision heuristic fallback engine."""
        text = f"{subject} {body}".lower()
        score = 0.05
        tactics = []
        triggers = []
        quotes = []
        impersonated = None
        
        # Urgency Triggers
        urgency_patterns = [
            r'urgent', r'immediate(ly)?', r'action required',
            r'account (will be |has been )?(blocked|suspended|terminated|frozen|disabled|locked|restricted|deactivated|closed)',
            r'account (block|freeze|lock|suspension|termination|restriction|closure)',
            r'within \d+\s*(hours?|hrs?|mins?|days?)', r'security alert', r'unauthorized access',
            r'terminated', r'freeze', r'locked', r'blocked'
        ]
        for p in urgency_patterns:
            m = re.search(p, text)
            if m:
                score += 0.30
                triggers.append("Urgency / Fear")
                tactics.append("Time-Pressure Coercion")
                quotes.append(m.group(0))
                break
                
        # Credential Harvesting & Identity Verification
        cred_patterns = [
            r'verify your (account|password|identity|credentials|card|details|email)',
            r'confirm your (details|password|information|identity|email)',
            r'click here to (login|sign in|reactivate|verify|unlock|unblock)',
            r'update your (payment|billing|password|security settings|credentials)',
            r'reset your password',
            r'verify immediately',
            r'verify now'
        ]
        for p in cred_patterns:
            m = re.search(p, text)
            if m:
                score += 0.40
                tactics.append("Credential Harvesting / Verification Lure")
                quotes.append(m.group(0))
                break
                
        # Financial / Invoice / BEC Lure
        fin_patterns = [
            r'invoice (attached|enclosed|overdue|#\d+)',
            r'wire transfer', r'direct deposit', r'payroll update',
            r'payment confirmation', r'bitcoin|crypto|usdt', r'gift card',
            r'routing number', r'acquisition payment', r'cannot take calls',
            r'confidential.*(?:task|transfer|payment|wire)'
        ]
        for p in fin_patterns:
            m = re.search(p, text)
            if m:
                score += 0.30
                tactics.append("Financial / Executive BEC Lure")
                quotes.append(m.group(0))
                break

        # Brand impersonation detection (word-boundary safe: avoids 'chase' in 'purchase')
        brands = {
            "microsoft": "Microsoft 365",
            "office365": "Microsoft Office 365",
            "paypal": "PayPal",
            "apple": "Apple ID",
            "amazon": "Amazon",
            "google": "Google Security",
            "docusign": "DocuSign",
            "netflix": "Netflix",
            "bank of america": "Bank of America",
            "chase": "Chase Bank",
            "wells fargo": "Wells Fargo",
            "dhl": "DHL Express",
            "fedex": "FedEx"
        }
        sender_clean = sender.lower()
        for b_key, b_name in brands.items():
            if re.search(r'\b' + re.escape(b_key) + r'\b', text):
                if b_key in sender_clean:
                    continue
                impersonated = b_name
                tactics.append(f"Impersonation of {b_name}")
                score += 0.15
                break

        # Legitimate communication attenuation if no credential/financial coercion
        if score < 0.40 and any(k in text for k in ["unsubscribe", "privacy policy", "all rights reserved", "weekly digest"]):
            score = max(0.03, score - 0.08)

        score = min(0.95, score)
        if score >= 0.75:
            level = "CRITICAL"
            intent = "High-Risk Credential Harvesting / Social Engineering"
        elif score >= 0.5:
            level = "HIGH"
            intent = "Social Engineering Pretext"
        elif score >= 0.25:
            level = "MEDIUM"
            intent = "Promotional or Suspicious Action Request"
        else:
            level = "LOW"
            intent = "Informational / Legitimate Communication"

        reasoning = f"Content evaluated with {len(tactics)} threat tactic(s) detected. "
        if triggers:
            reasoning += f"Key psychological coercion: {', '.join(set(triggers))}. "
        if impersonated:
            reasoning += f"Detected branding context: {impersonated}."
            
        return ContentRiskOutput(
            risk_score=round(score, 3),
            risk_level=level,
            intent=intent,
            detected_tactics=list(set(tactics)),
            impersonated_entity=impersonated,
            psychological_triggers=list(set(triggers)),
            suspicious_quotes=quotes[:3],
            reasoning_summary=reasoning.strip()
        )

llm_content_agent = LLMContentAgent()
