from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import desc, func

from backend.database.db import get_db
from backend.database.models import AnalysisAuditLog

router = APIRouter(prefix="/api/v1/history", tags=["History & Audits"])

@router.get("")
def list_history(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    verdict: Optional[str] = Query(None, pattern="^(SAFE|SUSPICIOUS|PHISHING)$"),
    db: Session = Depends(get_db)
):
    """Retrieves paginated audit log of previously analyzed emails."""
    q = db.query(AnalysisAuditLog)
    if verdict:
        q = q.filter(AnalysisAuditLog.verdict == verdict)
        
    total_count = q.count()
    records = q.order_by(desc(AnalysisAuditLog.timestamp)).offset((page - 1) * limit).limit(limit).all()

    return {
        "total_count": total_count,
        "page": page,
        "limit": limit,
        "records": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "subject": r.subject or "(No Subject)",
                "sender": r.sender or "(Unknown Sender)",
                "recipient": r.recipient or "",
                "url_count": r.url_count,
                "content_risk_level": r.content_risk_level,
                "url_risk_level": r.url_risk_level,
                "auth_risk_level": r.auth_risk_level,
                "fused_risk_score": r.fused_risk_score,
                "verdict": r.verdict,
                "confidence_score": r.confidence_score,
                "final_risk_score": r.final_risk_score,
                "executive_summary": r.executive_summary,
                "latency_ms": r.latency_ms
            }
            for r in records
        ]
    }

@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    """Computes overall pipeline scan statistics and threat breakdown."""
    total = db.query(AnalysisAuditLog).count()
    phishing = db.query(AnalysisAuditLog).filter(AnalysisAuditLog.verdict == "PHISHING").count()
    suspicious = db.query(AnalysisAuditLog).filter(AnalysisAuditLog.verdict == "SUSPICIOUS").count()
    safe = db.query(AnalysisAuditLog).filter(AnalysisAuditLog.verdict == "SAFE").count()

    avg_latency = db.query(func.avg(AnalysisAuditLog.latency_ms)).scalar() or 0.0

    return {
        "total_scans": total,
        "phishing_count": phishing,
        "suspicious_count": suspicious,
        "safe_count": safe,
        "avg_latency_ms": round(avg_latency, 2),
        "threat_percentage": round(((phishing + suspicious) / total * 100) if total > 0 else 0, 1)
    }

@router.get("/{audit_id}")
def get_audit_detail(audit_id: str, db: Session = Depends(get_db)):
    """Retrieves full json payload of a specific analysis audit."""
    record = db.query(AnalysisAuditLog).filter(AnalysisAuditLog.id == audit_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Audit log not found")
    return record.full_payload_json or {
        "id": record.id,
        "verdict": record.verdict,
        "final_decision": {
            "verdict": record.verdict,
            "risk_score": record.final_risk_score,
            "confidence_score": record.confidence_score,
            "executive_summary": record.executive_summary
        }
    }
