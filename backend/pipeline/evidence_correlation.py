import time
from typing import Any, Dict, List
from pydantic import BaseModel, Field

from backend.pipeline.feature_representation import UnifiedFeatureRepresentation
from backend.pipeline.multi_agent_investigation import MultiAgentInvestigationOutput


class CorroborationItem(BaseModel):
    indicator_title: str
    confirming_sources: List[str]
    confidence_weight: float
    significance: str


class CrossAgentCorrelationMatrix(BaseModel):
    fused_correlation_score: float = Field(..., ge=0.0, le=100.0)
    neural_feature_contribution: float
    multi_agent_contribution: float
    mcp_tool_contribution: float
    rag_knowledge_contribution: float = 0.0
    corroborating_evidence: List[CorroborationItem] = Field(default_factory=list)
    contradicting_evidence: List[str] = Field(default_factory=list)
    primary_attack_killchain_stage: str
    mitre_attack_matrix: Dict[str, str] = Field(default_factory=dict)
    fusion_latency_ms: float
    correlation_narrative: str


class EvidenceCorrelator:
    """
    Stage 9: Cross-Agent Evidence Correlation Engine.
    Fuses:
      - Stage 2-5 Trained Neural-Attention-BiGRU Representation
      - Stage 7 Parallel Multi-Agent Discoveries (Content, URL, Header Auth)
      - Stage 8 MCP External Tools (DNS, URL Sandbox, Domain Reputation, Threat Feeds)
      - Stage 8 RAG Knowledge Retrieval (MITRE ATT&CK & 10k Corpus)
    """

    def correlate(
        self,
        representation: UnifiedFeatureRepresentation,
        investigation: MultiAgentInvestigationOutput,
        mcp_payload: Any
    ) -> CrossAgentCorrelationMatrix:
        t0 = time.time()
        corroborations: List[CorroborationItem] = []
        contradictions: List[str] = []

        content = investigation.content_findings
        url = investigation.url_findings
        auth = investigation.auth_findings
        rag = investigation.threat_intel_findings

        # Extract structured MCP & RAG telemetry cleanly
        mcp_ext = getattr(mcp_payload, "mcp_external_tools", None)
        rag_tel = getattr(mcp_payload, "rag_knowledge_retrieval", None)
        sandbox_items = getattr(mcp_ext, "url_sandbox_results", []) if mcp_ext else []
        domain_rep = getattr(mcp_ext, "domain_reputation", {}) if mcp_ext else {}
        sec_feeds = getattr(mcp_ext, "security_api_threat_feeds", {}) if mcp_ext else {}

        has_sandbox_malicious = any(it.get("sandbox_verdict") == "MALICIOUS_DETONATED" for it in sandbox_items)
        has_sandbox_suspicious = any(it.get("sandbox_verdict") == "SUSPICIOUS_FLAGGED" for it in sandbox_items)
        has_credential_dom = any(bool(it.get("detected_input_forms")) for it in sandbox_items)

        # Backward compatibility check for legacy tool_calls_executed
        for c in getattr(mcp_payload, "tool_calls_executed", []):
            res = c.result if isinstance(c.result, dict) else {}
            if res.get("sandbox_verdict") == "MALICIOUS" or res.get("verdict") == "MALICIOUS":
                has_sandbox_malicious = True
            elif res.get("verdict") == "SUSPICIOUS":
                has_sandbox_suspicious = True

        # 1. Check Corroboration: Urgency & Credential / BEC Intent
        if (representation.threat_dimensions.semantic_urgency_intensity >= 0.45 or representation.threat_dimensions.coercive_sentiment_gradient >= 0.45) and content.risk_score >= 0.45:
            sources = ["Trained Neural-Attention-BiGRU", "Content & Psychological Agent"]
            if has_credential_dom:
                sources.append("MCP In-Site Form Scanner")
            corroborations.append(CorroborationItem(
                indicator_title="Coercive Urgency & Credential / Financial Pretext",
                confirming_sources=sources,
                confidence_weight=round(min(0.97, 0.70 + content.risk_score * 0.25), 2),
                significance="High probability of social engineering exploitation",
            ))

        # 2. Check Corroboration: Deceptive Link / URL Infrastructure
        if url.url_risk_score >= 0.45 or representation.threat_dimensions.deceptive_url_entropy >= 0.45 or has_sandbox_malicious:
            sources = ["URL Forensics Agent", "Neural Structural Feature Vector"]
            if has_sandbox_malicious:
                sources.append("MCP URL Deep-Scan Sandbox")
            corroborations.append(CorroborationItem(
                indicator_title="Malicious URL / Lookalike Infrastructure Deception",
                confirming_sources=sources,
                confidence_weight=round(min(0.98, 0.72 + url.url_risk_score * 0.25), 2),
                significance="High risk of credential capture or phishing redirection",
            ))

        # 3. Check Corroboration: Brand Impersonation & Auth Defect
        if auth.auth_risk_score >= 0.45 or representation.threat_dimensions.brand_impersonation_dissonance >= 0.45:
            sources = ["Header Authentication Agent", "Brand Dissonance Evaluator"]
            if rag.top_similarity_score >= 0.35:
                sources.append("Threat Intel RAG (MITRE ATT&CK)")
            corroborations.append(CorroborationItem(
                indicator_title="Brand Impersonation & Sender Alignment Defect",
                confirming_sources=sources,
                confidence_weight=round(min(0.96, 0.70 + auth.auth_risk_score * 0.25), 2),
                significance="Spoofed sender origin or domain alignment violation",
            ))

        # 4. Check Contradictions
        if auth.spf_status == "PASS" and auth.dkim_status == "PASS" and auth.display_name_spoofed:
            contradictions.append("Cryptographic SPF/DKIM passed for sending domain, but display name exhibited brand/executive impersonation.")
        if content.risk_score >= 0.50 and auth.spf_status == "PASS" and auth.dkim_status == "PASS" and auth.dmarc_status == "PASS" and url.url_risk_score < 0.25 and not auth.display_name_spoofed:
            contradictions.append("Elevated urgency phrasing detected, but cryptographic authentication and destination URLs are clean.")

        # 5. Calibrated Multi-Modal Score Synthesis (0 - 100)
        # Weights: Neural Model (0.30) + Tri-Agent Forensics (0.45) + MCP External Tools (0.15) + RAG Threat Intel (0.10)
        neural_contrib = representation.neural_composite_risk_score * 0.30

        # Adaptive tri-agent score (zero-link emails shift URL weight to content + auth)
        if url.url_count == 0:
            tri_agent_01 = (content.risk_score * 0.55) + (auth.auth_risk_score * 0.45)
        elif url.url_risk_score >= 0.70:
            tri_agent_01 = (url.url_risk_score * 0.50) + (content.risk_score * 0.30) + (auth.auth_risk_score * 0.20)
        elif auth.auth_risk_score >= 0.70:
            tri_agent_01 = (auth.auth_risk_score * 0.45) + (content.risk_score * 0.30) + (url.url_risk_score * 0.25)
        else:
            tri_agent_01 = (content.risk_score * 0.35) + (url.url_risk_score * 0.40) + (auth.auth_risk_score * 0.25)

        agent_contrib = (tri_agent_01 * 100.0) * 0.45

        # MCP external tools score (0 - 100)
        mcp_risk = 5.0
        if has_sandbox_malicious:
            mcp_risk = max(mcp_risk, 92.0)
        elif has_sandbox_suspicious:
            mcp_risk = max(mcp_risk, 62.0)
        dom_rep_score = float(domain_rep.get("reputation_score", 0.95))
        if dom_rep_score < 0.40:
            mcp_risk = max(mcp_risk, (1.0 - dom_rep_score) * 100.0)
        if int(sec_feeds.get("feed_detections", 0)) >= 2:
            mcp_risk = max(mcp_risk, 85.0)
        mcp_contrib = mcp_risk * 0.15

        # RAG threat knowledge contribution (0 - 100, using threat-only similarity)
        rag_sim = float(getattr(rag_tel, "historical_pattern_similarity", 0.0) if rag_tel else rag.top_similarity_score)
        rag_threat_100 = (rag_sim * 100.0) if rag_sim >= 0.35 else (rag_sim * 30.0)
        rag_contrib = rag_threat_100 * 0.10

        fused_score = neural_contrib + agent_contrib + mcp_contrib + rag_contrib

        # Corroboration boost only when strong high-confidence signals align
        high_conf_corrobs = [c for c in corroborations if c.confidence_weight >= 0.82]
        if len(high_conf_corrobs) >= 2:
            fused_score = max(fused_score + 8.0, 76.0)
        elif len(corroborations) >= 2:
            fused_score += 5.0

        # Critical single-vector floor (e.g. confirmed homoglyph/IP URL or DMARC fail + spoof)
        if url.url_risk_score >= 0.85 or auth.auth_risk_score >= 0.85 or has_sandbox_malicious:
            fused_score = max(fused_score, 80.0)

        # Clean baseline mitigation when authenticated + low content/URL/neural risk
        if (
            auth.spf_status == "PASS"
            and (auth.dkim_status == "PASS" or auth.dmarc_status == "PASS")
            and auth.dmarc_status != "FAIL"
            and not auth.display_name_spoofed
            and not auth.reply_to_mismatch
            and url.url_risk_score < 0.25
            and content.risk_score < 0.30
            and representation.neural_composite_risk_score < 35.0
        ):
            fused_score = min(fused_score, 20.0)

        fused_score = round(max(0.0, min(100.0, fused_score)), 1)

        # 6. MITRE ATT&CK Matrix Mapping
        mitre_map = {
            "Initial Access": "T1566.002 - Spearphishing Link" if url.url_count > 0 else "T1566.001 - Spearphishing Attachment",
            "Pre-Attack Recon": "T1589.002 - Gather Victim Identity Information",
            "Execution": "T1204.001 - User Execution: Malicious Link" if url.url_count > 0 else "T1204 - User Execution",
            "Defense Evasion": "T1036.007 - Impersonated Brand / Domain Spoofing",
            "Credential Access": "T1598 - Phishing for Information",
        }

        stage_name = (
            "Initial Access / Credential Harvesting"
            if fused_score >= 65
            else ("Pre-Attack Reconnaissance" if fused_score >= 35 else "Benign Communication")
        )

        latency = round((time.time() - t0) * 1000, 2)

        narrative = (
            f"Evidence Correlation synthesized neural representations ({round(neural_contrib, 1)} pts), "
            f"tri-agent forensics ({round(agent_contrib, 1)} pts), MCP tool telemetry ({round(mcp_contrib, 1)} pts), "
            f"and Threat Intel RAG ({round(rag_contrib, 1)} pts). "
            f"Identified {len(corroborations)} multi-source corroboration(s) with kill-chain stage: {stage_name}."
        )

        return CrossAgentCorrelationMatrix(
            fused_correlation_score=fused_score,
            neural_feature_contribution=round(neural_contrib, 2),
            multi_agent_contribution=round(agent_contrib, 2),
            mcp_tool_contribution=round(mcp_contrib, 2),
            rag_knowledge_contribution=round(rag_contrib, 2),
            corroborating_evidence=corroborations,
            contradicting_evidence=contradictions,
            primary_attack_killchain_stage=stage_name,
            mitre_attack_matrix=mitre_map,
            fusion_latency_ms=latency,
            correlation_narrative=narrative,
        )


evidence_correlator = EvidenceCorrelator()
