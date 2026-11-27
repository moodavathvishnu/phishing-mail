from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_

from backend.database.db import get_db
from backend.database.models import ThreatIntelligenceEntry
from backend.threat_intel_rag.knowledge_base import THREAT_INTEL_RECORDS

router = APIRouter(prefix="/api/v1/threat-intel", tags=["Threat Intel RAG"])

@router.get("")
def list_threat_intel(
    query: Optional[str] = Query(None, description="Search query across TTPs, keywords, tactics"),
    db: Session = Depends(get_db)
):
    """Retrieves all Threat Intelligence knowledge records with search capability."""
    q = db.query(ThreatIntelligenceEntry)
    if query:
        term = f"%{query.strip()}%"
        q = q.filter(
            or_(
                ThreatIntelligenceEntry.title.ilike(term),
                ThreatIntelligenceEntry.mitre_id.ilike(term),
                ThreatIntelligenceEntry.tactic.ilike(term),
                ThreatIntelligenceEntry.description.ilike(term)
            )
        )
    entries = q.all()
    if not entries:
        # Fallback to in-memory records
        return THREAT_INTEL_RECORDS
        
    return [
        {
            "id": e.id,
            "title": e.title,
            "mitre_id": e.mitre_id,
            "tactic": e.tactic,
            "severity": e.severity,
            "description": e.description,
            "keywords": e.keywords_json or [],
            "recommended_playbook": e.playbook
        }
        for e in entries
    ]
