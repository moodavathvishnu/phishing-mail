import time
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from backend.pipeline.email_features import ExtractedEmailFeatures
from backend.pipeline.feature_representation import UnifiedFeatureRepresentation
from backend.utils.llm_client import llm_client
from backend.threat_intel_rag.rag_engine import threat_intel_rag, RetrievedEvidence
from backend.agents.llm_content_agent import llm_content_agent, ContentRiskOutput
from backend.agents.url_analysis_agent import url_analysis_agent, URLRiskOutput
from backend.agents.header_analysis_agent import header_analysis_agent, AuthRiskOutput
from backend.utils.structured_logger import log_agent_metric

class MultiAgentInvestigationOutput(BaseModel):
    investigation_id: str
    total_investigation_latency_ms: float
    content_findings: ContentRiskOutput
    url_findings: URLRiskOutput
    auth_findings: AuthRiskOutput
    threat_intel_findings: RetrievedEvidence
    agent_execution_summaries: Dict[str, str]

class MultiAgentInvestigator:
    """
    Stage 7: Multi-Agent Investigation Layer.
    Dispatches targeted parallel investigations to specialized autonomous sub-agents:
    - Content & Psychological Threat Agent
    - URL Forensics & Sandboxing Agent
    - Header & Cryptographic Auth Agent
    - Threat Intel & MITRE ATT&CK RAG Agent
    """

    def investigate(
        self,
        subject: str,
        body_plain: str,
        body_html: Optional[str],
        sender: str,
        return_path: str,
        reply_to: str,
        headers: Dict[str, Any],
        urls: List[str],
        features: ExtractedEmailFeatures,
        representation: UnifiedFeatureRepresentation,
        enable_llm: bool = True
    ) -> MultiAgentInvestigationOutput:
        t0 = time.time()
        inv_id = f"inv_{int(time.time()*1000)}"

        # Execute specialized agents in parallel
        with ThreadPoolExecutor(max_workers=4) as executor:
            future_content = executor.submit(llm_content_agent.analyze, subject, body_plain, sender, enable_llm)
            future_url = executor.submit(url_analysis_agent.analyze, urls, body_plain, body_html)
            future_auth = executor.submit(header_analysis_agent.analyze, headers, sender, return_path, reply_to)

            content_res: ContentRiskOutput = future_content.result()
            url_res: URLRiskOutput = future_url.result()
            auth_res: AuthRiskOutput = future_auth.result()

        # Threat Intel RAG Retrieval based on agent discoveries
        rag_res: RetrievedEvidence = threat_intel_rag.retrieve_evidence(
            content_risk=content_res,
            url_risk=url_res,
            auth_risk=auth_res,
            subject=subject,
            body=body_plain
        )

        latency = round((time.time() - t0) * 1000, 2)

        summaries = {
            "Content & Psychological Agent": f"{content_res.risk_level} ({int(content_res.risk_score*100)}%) - Intent: {content_res.intent}",
            "URL Forensics Agent": f"{url_res.risk_level} ({int(url_res.url_risk_score*100)}%) - {url_res.url_count} URLs checked",
            "Header Authentication Agent": f"{auth_res.risk_level} ({int(auth_res.auth_risk_score*100)}%) - SPF: {auth_res.spf_status}, DKIM: {auth_res.dkim_status}",
            "Threat Intel RAG Agent": f"Matched {len(rag_res.matched_threats)} campaign(s) - Top Sim: {int(rag_res.top_similarity_score*100)}%"
        }

        log_agent_metric(
            agent="Multi-Agent Parallel Investigator",
            latency_ms=latency,
            score=round(max(content_res.risk_score, url_res.url_risk_score, auth_res.auth_risk_score), 3),
            used_llm=getattr(llm_client, "last_telemetry", {}).get("used_llm", False),
            fallback_used=getattr(llm_client, "last_telemetry", {}).get("fallback_used", False),
            json_parse_status=getattr(llm_client, "last_telemetry", {}).get("json_parse_status", "N/A"),
            model=getattr(llm_client, "last_telemetry", {}).get("model", "multi_agent"),
            details=f"Parallel completed: Content ({content_res.risk_level}), URL ({url_res.risk_level}), Auth ({auth_res.risk_level})"
        )

        return MultiAgentInvestigationOutput(
            investigation_id=inv_id,
            total_investigation_latency_ms=latency,
            content_findings=content_res,
            url_findings=url_res,
            auth_findings=auth_res,
            threat_intel_findings=rag_res,
            agent_execution_summaries=summaries
        )

multi_agent_investigator = MultiAgentInvestigator()
