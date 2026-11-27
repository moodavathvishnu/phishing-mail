import datetime
import uuid
from sqlalchemy import Column, String, Float, Integer, Text, Boolean, DateTime, JSON, ForeignKey
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

class User(Base):
    """
    Authenticated Google user profile.
    """
    __tablename__ = "users"

    id = Column(String(100), primary_key=True)  # Google Sub ID or UUID
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=True)
    avatar_url = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    last_login = Column(DateTime, default=datetime.datetime.utcnow)

    oauth_token = relationship("OAuthToken", back_populates="user", uselist=False, cascade="all, delete-orphan")

class OAuthToken(Base):
    """
    Encrypted Google OAuth 2.0 access and refresh tokens.
    """
    __tablename__ = "oauth_tokens"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String(100), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    encrypted_access_token = Column(Text, nullable=False)
    encrypted_refresh_token = Column(Text, nullable=True)
    token_expiry = Column(DateTime, nullable=True)
    scope = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    user = relationship("User", back_populates="oauth_token")

class EmailItem(Base):
    """
    Stores full inbox emails with attached multi-agent forensic security payload.
    """
    __tablename__ = "email_items"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String(100), ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    gmail_id = Column(String(100), nullable=True, index=True)
    thread_id = Column(String(100), nullable=True)
    sender_name = Column(String(255), nullable=True)
    sender_email = Column(String(255), nullable=True, index=True)
    recipient = Column(String(255), nullable=True)
    subject = Column(String(500), nullable=True, index=True)
    snippet = Column(Text, nullable=True)
    body_plain = Column(Text, nullable=True)
    body_html = Column(Text, nullable=True)
    raw_headers = Column(JSON, nullable=True)
    received_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    is_unread = Column(Boolean, default=True)
    has_attachments = Column(Boolean, default=False)
    
    # Security Assessment
    verdict = Column(String(50), default="SAFE", index=True)  # SAFE, SUSPICIOUS, PHISHING, QUARANTINED
    risk_score = Column(Float, default=0.0)
    confidence = Column(Float, default=95.0)
    threat_category = Column(String(100), default="Legitimate")
    
    # Active SOC Containment Status
    is_quarantined = Column(Boolean, default=False)
    is_sender_blocked = Column(Boolean, default=False)
    is_defanged = Column(Boolean, default=False)
    action_log = Column(JSON, default=list)

    # Full Agentic Pipeline JSON Payload
    pipeline_result_json = Column(JSON, nullable=True)

    user = relationship("User", backref="emails")

class BlockedSender(Base):
    """
    Stores globally or per-user blocked malicious senders and domains.
    """
    __tablename__ = "blocked_senders"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String(100), nullable=True, index=True)
    sender_or_domain = Column(String(255), nullable=False, index=True)
    block_type = Column(String(50), default="EMAIL")  # EMAIL or DOMAIN
    reason = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class AnalysisAuditLog(Base):
    """
    Stores historical analysis audit records.
    """
    __tablename__ = "analysis_audit_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    subject = Column(String(500), nullable=True)
    sender = Column(String(255), nullable=True, index=True)
    recipient = Column(String(255), nullable=True)
    body_snippet = Column(Text, nullable=True)
    url_count = Column(Integer, default=0)
    
    content_risk_score = Column(Float, default=0.0)
    content_risk_level = Column(String(50), default="LOW")
    content_intent = Column(String(255), nullable=True)
    
    url_risk_score = Column(Float, default=0.0)
    url_risk_level = Column(String(50), default="LOW")
    malicious_urls_json = Column(JSON, nullable=True)
    
    auth_risk_score = Column(Float, default=0.0)
    auth_risk_level = Column(String(50), default="LOW")
    spf_status = Column(String(50), default="NONE")
    dkim_status = Column(String(50), default="NONE")
    dmarc_status = Column(String(50), default="NONE")
    
    top_threat_matched = Column(String(255), nullable=True)
    fused_risk_score = Column(Float, default=0.0)
    
    verdict = Column(String(50), default="SAFE", index=True)
    confidence_score = Column(Float, default=0.0)
    final_risk_score = Column(Float, default=0.0)
    executive_summary = Column(Text, nullable=True)
    
    latency_ms = Column(Float, default=0.0)
    full_payload_json = Column(JSON, nullable=True)

class ThreatIntelligenceEntry(Base):
    """
    Threat Intelligence knowledge base entries stored in DB.
    """
    __tablename__ = "threat_intel_entries"

    id = Column(String(50), primary_key=True)
    title = Column(String(255), nullable=False)
    mitre_id = Column(String(50), nullable=False)
    tactic = Column(String(100), nullable=False)
    severity = Column(String(50), default="HIGH")
    description = Column(Text, nullable=False)
    keywords_json = Column(JSON, nullable=True)
    playbook = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
