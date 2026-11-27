from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.config import settings
from backend.agents.llm_content_agent import ContentRiskOutput
from backend.agents.url_analysis_agent import URLRiskOutput
from backend.agents.header_analysis_agent import AuthRiskOutput
from backend.threat_intel_rag.rag_engine import RetrievedEvidence

class FusedEvidence(BaseModel):
    content_risk_score: float
    url_risk_score: float
    auth_risk_score: float
    threat_intel_boost: float
    fused_composite_risk_score: float = Field(..., ge=0.0, le=100.0, description="Fused overall risk on 0-100 scale")
    dynamic_weights: Dict[str, float]
    corroborating_findings: List[str] = Field(default_factory=list)
    contradicting_findings: List[str] = Field(default_factory=list)
    risk_breakdown: Dict[str, float]
    rag_architecture: Optional[Dict[str, Any]] = None
    fusion_narrative: str
    engine_name: str = "Evidence Fusion Engine"

class EvidenceFusionEngine:
    """
    Evidence Fusion Engine:
    Combines Content Risk, URL Forensics, Header Authentication Risk,
    and Retrieved Threat Intelligence into a unified quantitative and qualitative evidence package.
    """

    def fuse(
        self,
        content_risk: ContentRiskOutput,
        url_risk: URLRiskOutput,
        auth_risk: AuthRiskOutput,
        retrieved_evidence: RetrievedEvidence,
        neural_score: Optional[float] = None
    ) -> FusedEvidence:
        """Fuses multi-modal agent evidence with adaptive weighting and cross-validation."""
        c_score = content_risk.risk_score
        u_score = url_risk.url_risk_score
        a_score = auth_risk.auth_risk_score
        
        # 1. Dynamic Weight Adjustment
        # Default baseline weights
        w_c = settings.CONTENT_RISK_WEIGHT  # ~0.35
        w_u = settings.URL_RISK_WEIGHT      # ~0.40
        w_a = settings.AUTH_RISK_WEIGHT     # ~0.25

        # Scenario A: Zero links (e.g. BEC / Executive impersonation) -> Shift URL weight to Content & Auth
        if url_risk.url_count == 0:
            w_c = 0.55
            w_a = 0.45
            w_u = 0.00
        # Scenario B: High-confidence malicious URL detected (homoglyph/typosquatting) -> Elevate URL weight
        elif u_score >= 0.70:
            w_u = 0.50
            w_c = 0.30
            w_a = 0.20
        # Scenario C: Severe Auth failure (DMARC Fail + Display Name Spoof) -> Elevate Auth weight
        elif a_score >= 0.70:
            w_a = 0.45
            w_c = 0.30
            w_u = 0.25

        # Normalize weights to sum to 1.0
        total_w = w_c + w_u + w_a
        w_c, w_u, w_a = w_c / total_w, w_u / total_w, w_a / total_w

        # 2. Threat Intel RAG Boost
        rag_boost = 0.0
        if retrieved_evidence.top_similarity_score >= 0.50 and retrieved_evidence.top_threat_id != "TTP-LEGIT-TRANSACTIONAL-008":
            rag_boost = retrieved_evidence.top_similarity_score * 0.15

        # 3. Cross-Factor Corroboration & Contradiction Detection
        corroborations = []
        contradictions = []

        # Corroboration 1: Brand impersonation in Content matching URL typosquatting
        if content_risk.impersonated_entity and any(u.is_typosquatted or u.is_homoglyph for u in url_risk.url_forensic_breakdown):
            corroborations.append(f"Content brand pretext ('{content_risk.impersonated_entity}') directly corroborated by deceptive URL registration.")

        # Corroboration 2: Auth Fail + Urgent Credential Lure
        if (a_score > 0.4 or auth_risk.dmarc_status == "FAIL") and c_score > 0.5:
            corroborations.append("Authentication anomaly corroborates suspicious credential/urgent content intent.")

        # Corroboration 3: Threat Intel matching observed indicators
        if retrieved_evidence.top_similarity_score > 0.4:
            corroborations.append(f"Observed behavioral profile corroborates active Threat Intel campaign: {retrieved_evidence.threat_intel_summary}")

        # Contradiction 1: Urgent content but clean SPF/DKIM/DMARC and no links (often internal announcement or marketing)
        if c_score > 0.5 and a_score < 0.2 and u_score < 0.2 and auth_risk.spf_status == "PASS" and auth_risk.dkim_status == "PASS":
            contradictions.append("Urgent language detected, but email originates from fully authenticated domain with zero malicious links (possible legitimate alert or marketing campaign).")

        # 4. Compute Composite Fused Score (0.0 to 100.0)
        base_fused = (c_score * w_c) + (u_score * w_u) + (a_score * w_a)
        
        # Apply corroboration multiplier or RAG boost
        if len(corroborations) >= 2:
            base_fused = min(1.0, base_fused * 1.12)
        elif len(contradictions) >= 1 and base_fused < 0.65:
            base_fused = max(0.05, base_fused * 0.85)

        base_fused = min(1.0, base_fused + rag_boost)
        final_score_100 = round(base_fused * 100, 1)

        # 5. 100% Agentic RAG Threat Intelligence & Forensics Grounding
        rag_grounded_score = max(u_score, a_score, retrieved_evidence.top_similarity_score, base_fused)
        
        # Primary decision driver identification
        if u_score >= 0.70:
            driver = "Malicious / Deceptive URL Registration Grounding"
        elif a_score >= 0.70:
            driver = "Sender Domain Authentication & DMARC Failure"
        elif retrieved_evidence.top_similarity_score >= 0.50:
            driver = f"MITRE ATT&CK {retrieved_evidence.top_threat_id or 'T1566'} Campaign Signature Match"
        elif c_score >= 0.65:
            driver = "Agentic Social Engineering & Pretexting Grounding"
        elif final_score_100 < 25:
            driver = "Cryptographically Verified Infrastructure & Clean Reputation Grounding"
        else:
            driver = "Multi-Agent Threat Intelligence Grounding"

        retrieved_campaign_items = [
            {
                "campaign": m.title,
                "mitre_technique": m.mitre_id,
                "threat_class": m.tactic,
                "similarity_score": m.similarity_score,
                "confidence": "High" if m.similarity_score >= 0.6 else "Medium"
            }
            for m in retrieved_evidence.matched_threats
        ]

        neural_01 = max(0.0, min(1.0, (neural_score / 100.0) if neural_score is not None else content_risk.bert_score))
        rag_grounded_score = max(u_score, a_score, retrieved_evidence.top_similarity_score, base_fused)
        has_neural = neural_score is not None or content_risk.bert_score > 0.0
        rag_w = 0.65 if has_neural else 1.0
        neural_w = 0.35 if has_neural else 0.0

        rag_arch_data = {
            "rag_weight": rag_w,
            "pretrained_model_weight": neural_w,
            "rag_forensic_score": round(rag_grounded_score, 3),
            "pretrained_semantic_score": round(neural_01, 3),
            "primary_decision_driver": driver,
            "retrieved_campaigns": retrieved_campaign_items
        }

        # 6. Narrative Synthesis
        narrative = (
            f"Evidence Fusion integrated Content Risk ({int(c_score*100)}%), "
            f"URL Risk ({int(u_score*100)}%), and Auth Risk ({int(a_score*100)}%) "
            f"with dynamic weighting [C:{w_c:.2f}, U:{w_u:.2f}, A:{w_a:.2f}]. "
        )
        if corroborations:
            narrative += f"Identified {len(corroborations)} reinforcing threat indicator(s). "
        if contradictions:
            narrative += f"Flagged {len(contradictions)} mitigating factor(s). "
        narrative += f"Composite fused risk metric calculated at {final_score_100}/100."

        return FusedEvidence(
            content_risk_score=round(c_score, 3),
            url_risk_score=round(u_score, 3),
            auth_risk_score=round(a_score, 3),
            threat_intel_boost=round(rag_boost, 3),
            fused_composite_risk_score=final_score_100,
            dynamic_weights={
                "content_weight": round(w_c, 3),
                "url_weight": round(w_u, 3),
                "auth_weight": round(w_a, 3)
            },
            corroborating_findings=corroborations,
            contradicting_findings=contradictions,
            risk_breakdown={
                "content_contribution": round(c_score * w_c * 100, 1),
                "url_contribution": round(u_score * w_u * 100, 1),
                "auth_contribution": round(a_score * w_a * 100, 1),
                "rag_boost_contribution": round(rag_boost * 100, 1)
            },
            rag_architecture=rag_arch_data,
            fusion_narrative=narrative
        )

evidence_fusion_engine = EvidenceFusionEngine()
