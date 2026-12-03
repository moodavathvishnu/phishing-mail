from typing import Any, Dict, List


def compact_pipeline_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Strips redundant duplicates, raw neural tensor matrices, and unbounded URL lists
    from a 10-stage pipeline result before persisting to SQLite, preventing DB bloat
    and out-of-memory crashes on the backend server.
    """
    if not isinstance(payload, dict):
        return payload

    # Shallow copy top-level dict
    p = dict(payload)

    # 1. Remove exact duplicate Stage 8 telemetry & legacy url_analysis blob
    if "stage8_mcp_rag_orchestration" in p and "stage8_mcp_telemetry" in p:
        p.pop("stage8_mcp_telemetry", None)
    p.pop("url_analysis", None)

    # 2. Compact Stage 8 MCP + RAG payload
    s8 = p.get("stage8_mcp_rag_orchestration")
    if isinstance(s8, dict):
        s8 = dict(s8)
        if "mcp_external_tools" in s8 and "tool_calls_executed" in s8:
            # Top-level tool_calls_executed is a legacy duplicate of mcp_external_tools.tool_calls_executed
            s8.pop("tool_calls_executed", None)
        ext = s8.get("mcp_external_tools")
        if isinstance(ext, dict):
            ext = dict(ext)
            if isinstance(ext.get("url_sandbox_results"), list):
                ext["url_sandbox_results"] = ext["url_sandbox_results"][:15]
            if isinstance(ext.get("tool_calls_executed"), list):
                ext["tool_calls_executed"] = ext["tool_calls_executed"][:15]
            s8["mcp_external_tools"] = ext
        p["stage8_mcp_rag_orchestration"] = s8

    # 3. Strip raw neural tensor matrices (never rendered in UI)
    s2 = p.get("stage2_bert_encoder")
    if isinstance(s2, dict):
        s2 = dict(s2)
        s2.pop("sequence_embeddings", None)
        s2.pop("cls_embedding", None)
        p["stage2_bert_encoder"] = s2

    s3 = p.get("stage3_multi_head_attention")
    if isinstance(s3, dict):
        s3 = dict(s3)
        s3.pop("attended_sequence", None)
        p["stage3_multi_head_attention"] = s3

    s4 = p.get("stage4_bigru")
    if isinstance(s4, dict):
        s4 = dict(s4)
        s4.pop("concatenated_pooled_state", None)
        p["stage4_bigru"] = s4

    s5 = p.get("stage5_feature_representation")
    if isinstance(s5, dict):
        s5 = dict(s5)
        s5.pop("unified_embedding_vector", None)
        p["stage5_feature_representation"] = s5

    # 4. Compact Stage 1 extracted features
    s1 = p.get("stage1_email_features")
    if isinstance(s1, dict):
        s1 = dict(s1)
        s1.pop("raw_feature_vector", None)
        s1.pop("body_plain", None)
        s1.pop("body_html", None)
        if isinstance(s1.get("extracted_urls"), list):
            s1["extracted_urls"] = s1["extracted_urls"][:20]
        p["stage1_email_features"] = s1

    # 5. Cap URL forensic breakdowns to top 15 highest-risk URLs
    def _compact_url_risk(ur: Any) -> Any:
        if not isinstance(ur, dict):
            return ur
        ur = dict(ur)
        breakdown = ur.get("url_forensic_breakdown")
        if isinstance(breakdown, list) and len(breakdown) > 15:
            sorted_b = sorted(
                breakdown,
                key=lambda x: x.get("risk_score", 0.0) if isinstance(x, dict) else 0.0,
                reverse=True,
            )[:15]
            ur["url_forensic_breakdown"] = sorted_b
        return ur

    if "url_risk" in p:
        p["url_risk"] = _compact_url_risk(p["url_risk"])

    s7 = p.get("stage7_multi_agent_investigation")
    if isinstance(s7, dict):
        s7 = dict(s7)
        if "url_findings" in s7:
            s7["url_findings"] = _compact_url_risk(s7["url_findings"])
        p["stage7_multi_agent_investigation"] = s7

    return p
