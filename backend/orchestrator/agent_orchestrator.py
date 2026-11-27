import time
import uuid
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from backend.utils.email_parser import email_parser
from backend.pipeline.email_features import email_feature_extractor, ExtractedEmailFeatures
from backend.pipeline.bert_encoder import bert_encoder, BERTEncodedOutput
from backend.pipeline.multi_head_attention import multi_head_attention, MultiHeadAttentionOutput
from backend.pipeline.bigru_layer import bigru_layer, BiGRUOutput
from backend.pipeline.feature_representation import feature_representation_synthesizer, UnifiedFeatureRepresentation
from backend.pipeline.agentic_graph import agentic_graph_router, AgenticGraphExecutionTrace
from backend.pipeline.multi_agent_investigation import multi_agent_investigator, MultiAgentInvestigationOutput
from backend.pipeline.mcp_rag_engine import mcp_rag_engine, MCPRAGInvestigationPayload
from backend.pipeline.mcp_layer import mcp_layer, MCPContextPayload
from backend.pipeline.evidence_correlation import evidence_correlator, CrossAgentCorrelationMatrix
from backend.pipeline.decision_engine import deep_decision_engine, PipelineDecisionOutput

# Backward compatibility models
from backend.agents.llm_content_agent import ContentRiskOutput
from backend.agents.url_analysis_agent import URLRiskOutput
from backend.agents.header_analysis_agent import AuthRiskOutput
from backend.threat_intel_rag.rag_engine import RetrievedEvidence
from backend.fusion.evidence_fusion import evidence_fusion_engine, FusedEvidence
from backend.decision.decision_engine import FinalDecisionOutput
from backend.agents.deep_threat_evaluator import DeepForensicEvaluation

class StageTrace(BaseModel):
    stage_index: int
    stage_name: str
    status: str
    duration_ms: float
    summary: str

class OrchestratorPipelineResult(BaseModel):
    analysis_id: str
    timestamp: str
    total_latency_ms: float
    
    # Input summary
    email_metadata: Dict[str, Any]
    
    # Complete 10-Stage Pipeline Outputs
    stage1_email_features: ExtractedEmailFeatures
    stage2_bert_encoder: BERTEncodedOutput
    stage3_multi_head_attention: MultiHeadAttentionOutput
    stage4_bigru: BiGRUOutput
    stage5_feature_representation: UnifiedFeatureRepresentation
    stage6_agentic_graph: AgenticGraphExecutionTrace
    stage7_multi_agent_investigation: MultiAgentInvestigationOutput
    stage8_mcp_rag_orchestration: MCPRAGInvestigationPayload
    stage8_mcp_telemetry: Optional[Any] = None
    stage9_evidence_correlation: CrossAgentCorrelationMatrix
    stage10_decision_engine: PipelineDecisionOutput
    
    # Backward Compatibility Aliases
    content_risk: ContentRiskOutput
    url_risk: URLRiskOutput
    auth_risk: AuthRiskOutput
    retrieved_evidence: RetrievedEvidence
    fused_evidence: FusedEvidence
    final_decision: FinalDecisionOutput
    deep_forensic_evaluation: Optional[DeepForensicEvaluation] = None
    
    # Observability Execution Traces across 10 stages
    execution_traces: List[StageTrace] = Field(default_factory=list)

class AgentOrchestrator:
    """
    Master 10-Stage Agentic Architecture Orchestrator:
    Email Features → BERT Encoder → Multi-Head Attention → BiGRU →
    Feature Representation → Agentic Graph → Multi-Agent Investigation →
    MCP → Evidence Correlation → Decision Engine.
    """

    def analyze_email(
        self,
        raw_eml: Optional[str] = None,
        subject: str = "",
        body_plain: str = "",
        body_html: Optional[str] = None,
        sender: str = "",
        to: str = "",
        return_path: str = "",
        reply_to: str = "",
        headers: Optional[Dict[str, Any]] = None,
        urls: Optional[List[str]] = None,
        enable_llm: bool = True
    ) -> OrchestratorPipelineResult:
        pipeline_start = time.time()
        analysis_id = str(uuid.uuid4())
        traces: List[StageTrace] = []

        # 0. Parse Raw Input
        if raw_eml:
            parsed = email_parser.parse_raw_eml(raw_eml)
            subject = subject or parsed.get("subject", "")
            sender = sender or parsed.get("sender", "")
            to = to or parsed.get("to", "")
            return_path = return_path or parsed.get("return_path", "")
            reply_to = reply_to or parsed.get("reply_to", "")
            headers = headers or parsed.get("headers", {})
            body_plain = body_plain or parsed.get("body_plain", "")
            body_html = body_html or parsed.get("body_html", "")

        headers = headers or {}
        extracted_urls = urls if urls is not None else email_parser.extract_urls(body_plain, body_html)

        # -----------------------------------------------------------------
        # STAGE 1: Email Features Extraction
        # -----------------------------------------------------------------
        t1_start = time.time()
        features: ExtractedEmailFeatures = email_feature_extractor.extract(
            subject=subject,
            body_plain=body_plain,
            body_html=body_html,
            sender=sender,
            return_path=return_path,
            reply_to=reply_to,
            headers=headers,
            urls=extracted_urls
        )
        t1_ms = round((time.time() - t1_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=1,
            stage_name="Email Features Extraction",
            status="SUCCESS",
            duration_ms=t1_ms,
            summary=f"Extracted {len(features.tokens)} tokens, {features.url_count} URLs, Auth alignment: {int(features.auth_alignment_score*100)}%"
        ))

        # -----------------------------------------------------------------
        # STAGE 2: BERT Transformer Contextual Encoder
        # -----------------------------------------------------------------
        t2_start = time.time()
        bert_out: BERTEncodedOutput = bert_encoder.encode(
            tokens=features.tokens,
            subject=subject,
            sender=sender
        )
        t2_ms = round((time.time() - t2_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=2,
            stage_name="BERT Transformer Contextual Encoder",
            status="SUCCESS",
            duration_ms=t2_ms,
            summary=f"Embedded {bert_out.token_count} tokens into 768-dim space (Semantic Energy: {bert_out.semantic_energy})"
        ))

        # -----------------------------------------------------------------
        # STAGE 3: Multi-Head Self-Attention Layer (8 Heads)
        # -----------------------------------------------------------------
        t3_start = time.time()
        attn_out: MultiHeadAttentionOutput = multi_head_attention.compute_attention(
            sequence_matrix=bert_out.sequence_embeddings,
            tokens=bert_out.tokens
        )
        t3_ms = round((time.time() - t3_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=3,
            stage_name="Multi-Head Self-Attention (8 Heads)",
            status="SUCCESS",
            duration_ms=t3_ms,
            summary=f"Calculated 8-head cross-token attention (Focus tokens: {', '.join(attn_out.critical_focus_tokens[:3]) or 'Standard'})"
        ))

        # -----------------------------------------------------------------
        # STAGE 4: Bidirectional Gated Recurrent Unit (BiGRU)
        # -----------------------------------------------------------------
        t4_start = time.time()
        bigru_out: BiGRUOutput = bigru_layer.process_sequence(
            attended_sequence=attn_out.attended_sequence
        )
        t4_ms = round((time.time() - t4_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=4,
            stage_name="BiGRU Bidirectional Recurrent Layer",
            status="SUCCESS",
            duration_ms=t4_ms,
            summary=f"Bidirectional sequential recurrence pooled to 256-dim (Escalation velocity: {bigru_out.temporal_threat_velocity})"
        ))

        # -----------------------------------------------------------------
        # STAGE 5: Unified Feature Representation Synthesizer
        # -----------------------------------------------------------------
        t5_start = time.time()
        representation: UnifiedFeatureRepresentation = feature_representation_synthesizer.synthesize(
            features=features,
            bert_out=bert_out,
            attn_out=attn_out,
            bigru_out=bigru_out
        )
        t5_ms = round((time.time() - t5_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=5,
            stage_name="Unified Neural-Semantic Feature Representation",
            status="SUCCESS",
            duration_ms=t5_ms,
            summary=f"Neural Composite Score: {representation.neural_composite_risk_score}/100, Investigation Mode: {representation.routing_triggers.priority_investigation_mode}"
        ))

        # -----------------------------------------------------------------
        # STAGE 6: Agentic Graph State Orchestrator & Router
        # -----------------------------------------------------------------
        t6_start = time.time()
        graph_trace: AgenticGraphExecutionTrace = agentic_graph_router.plan_and_route(
            rep=representation
        )
        t6_ms = round((time.time() - t6_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=6,
            stage_name="Agentic Graph State Router",
            status="SUCCESS",
            duration_ms=t6_ms,
            summary=f"Graph scheduled {len(graph_trace.active_path)} workflow nodes along {graph_trace.routing_decision}"
        ))

        # -----------------------------------------------------------------
        # STAGE 7: Parallel Multi-Agent Deep Investigation
        # -----------------------------------------------------------------
        t7_start = time.time()
        investigation: MultiAgentInvestigationOutput = multi_agent_investigator.investigate(
            subject=subject,
            body_plain=body_plain,
            body_html=body_html,
            sender=sender,
            return_path=return_path,
            reply_to=reply_to,
            headers=headers,
            urls=extracted_urls,
            features=features,
            representation=representation,
            enable_llm=enable_llm
        )
        t7_ms = round((time.time() - t7_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=7,
            stage_name="Multi-Agent Investigation Layer",
            status="SUCCESS",
            duration_ms=t7_ms,
            summary=f"Tri-Agent & RAG completed: Content ({investigation.content_findings.risk_level}), URL ({investigation.url_findings.risk_level}), Auth ({investigation.auth_findings.risk_level})"
        ))

        # -----------------------------------------------------------------
        # STAGE 8: Investigation Orchestration: MCP + RAG Engine
        # -----------------------------------------------------------------
        t8_start = time.time()
        mcp_rag_payload: MCPRAGInvestigationPayload = mcp_rag_engine.orchestrate(
            sender_domain=features.sender_domain,
            sender=sender,
            subject=subject,
            body_plain=body_plain,
            urls=extracted_urls,
            claimed_brand=investigation.content_findings.impersonated_entity,
            content_risk=investigation.content_findings,
            url_risk=investigation.url_findings,
            auth_risk=investigation.auth_findings
        )
        t8_ms = round((time.time() - t8_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=8,
            stage_name="Investigation Orchestration: MCP + RAG",
            status="SUCCESS",
            duration_ms=t8_ms,
            summary=f"MCP: {len(mcp_rag_payload.mcp_external_tools.tool_calls_executed)} tool calls (DNS, Sandbox, Security APIs) | RAG: {mcp_rag_payload.rag_knowledge_retrieval.retrieved_reports_count} threat reports"
        ))

        # -----------------------------------------------------------------
        # STAGE 9: Cross-Agent Evidence Correlation Matrix
        # -----------------------------------------------------------------
        t9_start = time.time()
        correlation: CrossAgentCorrelationMatrix = evidence_correlator.correlate(
            representation=representation,
            investigation=investigation,
            mcp_payload=mcp_rag_payload
        )
        t9_ms = round((time.time() - t9_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=9,
            stage_name="Cross-Agent Evidence Correlation Matrix",
            status="SUCCESS",
            duration_ms=t9_ms,
            summary=f"Fused Correlation Score: {correlation.fused_correlation_score}/100, Corroborations: {len(correlation.corroborating_evidence)}"
        ))

        # -----------------------------------------------------------------
        # STAGE 10: Final Decision Engine & SOC Incident Response
        # -----------------------------------------------------------------
        t10_start = time.time()
        decision: PipelineDecisionOutput = deep_decision_engine.decide(
            subject=subject,
            sender=sender,
            features=features,
            representation=representation,
            investigation=investigation,
            mcp_payload=mcp_rag_payload,
            correlation=correlation,
            enable_llm=enable_llm
        )
        t10_ms = round((time.time() - t10_start) * 1000, 2)
        traces.append(StageTrace(
            stage_index=10,
            stage_name="Decision Engine (Rule Gatekeeper + LLM Officer)",
            status="SUCCESS",
            duration_ms=t10_ms,
            summary=f"Verdict: {decision.verdict} ({decision.final_risk_score}/100, Conf: {decision.confidence_score}%)"
        ))

        total_latency = round((time.time() - pipeline_start) * 1000, 2)

        # Build backward-compatible wrapper objects
        legacy_fused = evidence_fusion_engine.fuse(
            content_risk=investigation.content_findings,
            url_risk=investigation.url_findings,
            auth_risk=investigation.auth_findings,
            retrieved_evidence=investigation.threat_intel_findings,
            neural_score=representation.neural_composite_risk_score
        )

        legacy_decision = FinalDecisionOutput(
            verdict=decision.verdict,
            risk_score=decision.final_risk_score,
            confidence_score=decision.confidence_score,
            threat_category=decision.threat_category,
            what_happened=decision.what_happened,
            why_risky=decision.why_risky,
            what_to_do=decision.what_to_do,
            executive_summary=decision.executive_summary,
            key_threat_indicators=decision.key_threat_indicators,
            detailed_soc_analysis=decision.detailed_soc_analysis,
            remediation_playbook=decision.remediation_playbook,
            rule_overrides_applied=decision.rule_overrides_applied,
            triggered_rules=decision.triggered_rules,
            decision_engine_mode="10-Stage Neural-Agentic Pipeline (BERT → Attention → BiGRU → Graph → Multi-Agent → MCP+RAG → Correlation → Decision Engine)"
        )

        return OrchestratorPipelineResult(
            analysis_id=analysis_id,
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            total_latency_ms=total_latency,
            email_metadata={
                "subject": subject,
                "sender": sender,
                "to": to,
                "return_path": return_path,
                "reply_to": reply_to,
                "url_count": len(extracted_urls),
                "has_html": bool(body_html)
            },
            stage1_email_features=features,
            stage2_bert_encoder=bert_out,
            stage3_multi_head_attention=attn_out,
            stage4_bigru=bigru_out,
            stage5_feature_representation=representation,
            stage6_agentic_graph=graph_trace,
            stage7_multi_agent_investigation=investigation,
            stage8_mcp_rag_orchestration=mcp_rag_payload,
            stage8_mcp_telemetry=mcp_rag_payload,
            stage9_evidence_correlation=correlation,
            stage10_decision_engine=decision,
            content_risk=investigation.content_findings,
            url_risk=investigation.url_findings,
            auth_risk=investigation.auth_findings,
            retrieved_evidence=investigation.threat_intel_findings,
            fused_evidence=legacy_fused,
            final_decision=legacy_decision,
            execution_traces=traces
        )

agent_orchestrator = AgentOrchestrator()
