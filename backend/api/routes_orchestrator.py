from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database.db import get_db
from backend.database.models import AnalysisAuditLog
from backend.orchestrator.agent_orchestrator import agent_orchestrator, OrchestratorPipelineResult
from backend.utils.structured_logger import get_recent_agent_metrics

router = APIRouter(prefix="/api/v1/orchestrator", tags=["Agentic Orchestrator"])

class AnalyzeEmailRequest(BaseModel):
    raw_eml: Optional[str] = Field(None, description="Raw RFC 5322 EML email text")
    subject: Optional[str] = Field("", description="Email subject")
    sender: Optional[str] = Field("", description="Sender address or Display Name <email>")
    to: Optional[str] = Field("", description="Recipient email")
    return_path: Optional[str] = Field("", description="Envelope Return-Path header")
    reply_to: Optional[str] = Field("", description="Reply-To header")
    body_plain: Optional[str] = Field("", description="Plain text email body")
    body_html: Optional[str] = Field(None, description="HTML email body")
    headers: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Custom headers key-value map")
    urls: Optional[List[str]] = Field(None, description="Explicit list of URLs to scan (optional)")

@router.post("/analyze", response_model=OrchestratorPipelineResult)
def analyze_email(req: AnalyzeEmailRequest, db: Session = Depends(get_db)):
    """
    Triggers the complete Multi-Agent Phishing Defense Pipeline:
    1. Agentic Orchestrator
    2. 3 Parallel Sub-Agents (LLM Content, URL Analysis, Header Auth)
    3. Threat Intel RAG Knowledge Retrieval
    4. Evidence Fusion
    5. Rule + LLM Decision Engine -> SAFE | SUSPICIOUS | PHISHING
    """
    if not req.raw_eml and not req.subject and not req.body_plain:
        raise HTTPException(status_code=400, detail="Must provide at least 'raw_eml' or ('subject' and 'body_plain').")

    result: OrchestratorPipelineResult = agent_orchestrator.analyze_email(
        raw_eml=req.raw_eml,
        subject=req.subject or "",
        body_plain=req.body_plain or "",
        body_html=req.body_html,
        sender=req.sender or "",
        to=req.to or "",
        return_path=req.return_path or "",
        reply_to=req.reply_to or "",
        headers=req.headers,
        urls=req.urls
    )

    # Save record to Database
    try:
        audit = AnalysisAuditLog(
            id=result.analysis_id,
            subject=result.email_metadata.get("subject"),
            sender=result.email_metadata.get("sender"),
            recipient=result.email_metadata.get("to"),
            body_snippet=(req.body_plain or req.raw_eml or "")[:300],
            url_count=result.url_risk.url_count,
            content_risk_score=result.content_risk.risk_score,
            content_risk_level=result.content_risk.risk_level,
            content_intent=result.content_risk.intent,
            url_risk_score=result.url_risk.url_risk_score,
            url_risk_level=result.url_risk.risk_level,
            malicious_urls_json=result.url_risk.malicious_urls,
            auth_risk_score=result.auth_risk.auth_risk_score,
            auth_risk_level=result.auth_risk.risk_level,
            spf_status=result.auth_risk.spf_status,
            dkim_status=result.auth_risk.dkim_status,
            dmarc_status=result.auth_risk.dmarc_status,
            top_threat_matched=result.retrieved_evidence.matched_threats[0].title if result.retrieved_evidence.matched_threats else None,
            fused_risk_score=result.fused_evidence.fused_composite_risk_score,
            verdict=result.final_decision.verdict,
            confidence_score=result.final_decision.confidence_score,
            final_risk_score=result.final_decision.risk_score,
            executive_summary=result.final_decision.executive_summary,
            latency_ms=result.total_latency_ms,
            full_payload_json=result.model_dump()
        )
        db.add(audit)
        db.commit()
    except Exception as e:
        db.rollback()

    return result

@router.get("/presets")
def get_email_presets():
    """Returns curated realistic sample presets for instant interactive testing in UI."""
    return [
        {
            "id": "preset-m365-phish",
            "name": "Microsoft 365 Password Expiry Phish (EvilProxy)",
            "type": "PHISHING",
            "subject": "ACTION REQUIRED: Your Microsoft 365 Password Expires in 24 Hours",
            "sender": "\"Microsoft IT Security\" <support@sec-micros0ft-auth.xyz>",
            "return_path": "bounce@sec-micros0ft-auth.xyz",
            "reply_to": "attacker-inbox@sec-micros0ft-auth.xyz",
            "headers": {
                "From": "\"Microsoft IT Security\" <support@sec-micros0ft-auth.xyz>",
                "Authentication-Results": "spf=fail (sender IP 185.220.101.5 not authorized); dkim=fail; dmarc=fail action=none",
                "Received-SPF": "fail (domain sec-micros0ft-auth.xyz)",
                "Return-Path": "<bounce@sec-micros0ft-auth.xyz>"
            },
            "body_plain": "Dear User,\n\nYour enterprise Microsoft 365 password is set to expire in 24 hours. Failure to update your credentials will result in immediate suspension of email and OneDrive access.\n\nPlease verify your credentials now at: https://login.microsoft.com.sec-micros0ft-auth.xyz/auth/login?session=98231\n\nIT Support Desk\nMicrosoft 365 Global Admin",
            "urls": ["https://login.microsoft.com.sec-micros0ft-auth.xyz/auth/login?session=98231"]
        },
        {
            "id": "preset-ceo-bec",
            "name": "CEO Wire Transfer Fraud (Executive BEC)",
            "type": "PHISHING",
            "subject": "Confidential: Urgent Domestic Wire Transfer Request",
            "sender": "\"John Doe (CEO)\" <ceo.john.doe.personal77@gmail.com>",
            "return_path": "ceo.john.doe.personal77@gmail.com",
            "reply_to": "exec-private-desk@protonmail.com",
            "headers": {
                "From": "\"John Doe (CEO)\" <ceo.john.doe.personal77@gmail.com>",
                "Authentication-Results": "spf=pass (google.com); dkim=pass (google.com); dmarc=none",
                "Reply-To": "exec-private-desk@protonmail.com"
            },
            "body_plain": "Hi Team,\n\nI am currently in an offsite executive board meeting and cannot take calls. We need to process an urgent confidential vendor acquisition payment of $42,500 today.\n\nPlease reply immediately with the wire transfer confirmation form so I can send the overseas bank routing number.\n\nThanks,\nJohn Doe\nChief Executive Officer",
            "urls": []
        },
        {
            "id": "preset-docusign-lure",
            "name": "DocuSign e-Signature Shortener Link",
            "type": "SUSPICIOUS",
            "subject": "Please DocuSign: 2026 Compensation & Bonus Revision.pdf",
            "sender": "\"DocuSign Document Delivery\" <service@docusign-docs-notice.com>",
            "return_path": "mailer@docusign-docs-notice.com",
            "reply_to": "service@docusign-docs-notice.com",
            "headers": {
                "From": "\"DocuSign Document Delivery\" <service@docusign-docs-notice.com>",
                "Authentication-Results": "spf=softfail; dkim=none; dmarc=none"
            },
            "body_plain": "DocuSign Notification\n\nHR Department has sent you a document for digital signature: '2026 Compensation & Bonus Revision.pdf'.\n\nReview & Sign Document: http://bit.ly/3xHRBonusReview\n\nThis link will expire in 48 hours.",
            "urls": ["http://bit.ly/3xHRBonusReview"]
        },
        {
            "id": "preset-benign-newsletter",
            "name": "Legitimate Cloud Architecture Newsletter (Safe)",
            "type": "SAFE",
            "subject": "Weekly Engineering Digest: Distributed Systems & AI Pipelines #42",
            "sender": "\"Tech Digest\" <newsletter@engineering-digest.org>",
            "return_path": "bounce@engineering-digest.org",
            "reply_to": "contact@engineering-digest.org",
            "headers": {
                "From": "\"Tech Digest\" <newsletter@engineering-digest.org>",
                "Authentication-Results": "spf=pass (engineering-digest.org); dkim=pass header.i=@engineering-digest.org; dmarc=pass header.from=engineering-digest.org",
                "Received-SPF": "pass",
                "DKIM-Signature": "v=1; a=rsa-sha256; d=engineering-digest.org; s=202601; ..."
            },
            "body_plain": "Hello Engineers,\n\nWelcome to edition #42 of our engineering digest. In this issue:\n1. Building resilient agentic pipelines\n2. Optimizing database indexes for scale\n3. KaTeX and Markdown rendering tips\n\nRead the full articles on our blog: https://engineering-digest.org/articles/2026/edition-42\n\nTo update your preferences or unsubscribe: https://engineering-digest.org/unsubscribe?id=829182",
            "urls": ["https://engineering-digest.org/articles/2026/edition-42", "https://engineering-digest.org/unsubscribe?id=829182"]
        },
        {
            "id": "preset-rapido-promo",
            "name": "Rapido Exclusive Invite Promo (Verified Safe)",
            "type": "SAFE",
            "subject": "EXCLUSIVE INVITE for moodavath Vishnu! 💌",
            "sender": "Rapido <hello@updates.rapido.bike>",
            "return_path": "hello@updates.rapido.bike",
            "reply_to": "hello@updates.rapido.bike",
            "headers": {
                "From": "Rapido <hello@updates.rapido.bike>",
                "Authentication-Results": "spf=pass (updates.rapido.bike); dkim=pass header.i=@updates.rapido.bike; dmarc=pass header.from=updates.rapido.bike",
                "Received-SPF": "pass",
                "DKIM-Signature": "v=1; a=rsa-sha256; d=updates.rapido.bike; s=2026"
            },
            "body_plain": "Hi Vishnu,\n\nYou have an exclusive invite for discounted bike rides and auto bookings in your city! Open your Rapido app now to claim your discount coupon:\n\nClaim Invite: https://updates.rapido.bike/invite?code=123\n\nEnjoy safe and fast commutes,\nTeam Rapido",
            "urls": ["https://updates.rapido.bike/invite?code=123"]
        }
    ]

@router.get("/metrics")
def get_agent_metrics(limit: int = 50):
    """Returns recent structured agent telemetry metrics (latency, score, LLM vs fallback, JSON status)."""
    return get_recent_agent_metrics(limit)
