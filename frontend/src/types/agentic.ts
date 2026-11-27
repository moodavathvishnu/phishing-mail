export interface ContentRiskOutput {
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  intent: string;
  detected_tactics: string[];
  impersonated_entity?: string | null;
  psychological_triggers: string[];
  suspicious_quotes: string[];
  reasoning_summary: string;
  agent_name: string;
}

export interface URLForensicDetail {
  url: string;
  domain: string;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  is_ip_address: boolean;
  is_homoglyph: boolean;
  is_typosquatted: boolean;
  is_shortener: boolean;
  is_suspicious_tld: boolean;
  has_subdomain_deception: boolean;
  has_credential_deception: boolean;
  target_brand_impersonated?: string | null;
  flags: string[];
  in_site_dom?: {
    final_destination_url?: string;
    redirect_count?: number;
    redirect_chain?: string[];
    page_title?: string | null;
    has_password_input?: boolean;
    has_credit_card_input?: boolean;
    has_credential_form?: boolean;
    form_action_domains?: string[];
    has_third_party_form_post?: boolean;
    has_obfuscated_scripts?: boolean;
    has_hidden_iframe?: boolean;
    in_site_findings?: string[];
  };
  web_intelligence?: {
    domain?: string;
    ip_addresses?: string[];
    has_dns_resolution?: boolean;
    domain_age_days?: number;
    is_newly_registered?: boolean;
    is_free_hosting_provider?: boolean;
    hosting_provider?: string;
    threat_intel_matches?: string[];
    web_intel_findings?: string[];
  };
  in_site_summary?: string;
  web_intel_summary?: string;
}

export interface URLRiskOutput {
  url_count: number;
  url_risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  malicious_urls: string[];
  suspicious_urls: string[];
  url_forensic_breakdown: URLForensicDetail[];
  detected_techniques: string[];
  reasoning_summary: string;
  agent_name: string;
}

export interface AuthRiskOutput {
  auth_risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  spf_status: string;
  dkim_status: string;
  dmarc_status: string;
  alignment_status: string;
  display_name_spoofed: boolean;
  reply_to_mismatch: boolean;
  sender_domain: string;
  return_path_domain: string;
  hop_count: number;
  auth_anomalies: string[];
  reasoning_summary: string;
  agent_name: string;
}

export interface ThreatMatch {
  id: string;
  title: string;
  mitre_id: string;
  tactic: string;
  severity: string;
  similarity_score: number;
  match_justification: string;
  recommended_playbook: string;
  typical_indicators: string[];
}

export interface RetrievedEvidence {
  matched_threats: ThreatMatch[];
  top_threat_id?: string | null;
  top_similarity_score: number;
  threat_intel_summary: string;
  mitre_attack_tactics: string[];
  recommended_mitigation_playbook: string;
}

export interface FusedEvidence {
  content_risk_score: number;
  url_risk_score: number;
  auth_risk_score: number;
  threat_intel_boost: number;
  fused_composite_risk_score: number;
  dynamic_weights: {
    content_weight: number;
    url_weight: number;
    auth_weight: number;
  };
  corroborating_findings: string[];
  contradicting_findings: string[];
  risk_breakdown: {
    content_contribution: number;
    url_contribution: number;
    auth_contribution: number;
    rag_boost_contribution: number;
  };
  fusion_narrative: string;
  engine_name: string;
}

export interface TriggeredRule {
  rule_id: string;
  rule_name: string;
  severity: string;
  action: string;
  description: string;
}

export interface FinalDecisionOutput {
  verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
  risk_score: number;
  confidence_score: number;
  threat_category: string;
  executive_summary: string;
  key_threat_indicators: string[];
  detailed_soc_analysis: string;
  remediation_playbook: string[];
  rule_overrides_applied: boolean;
  triggered_rules: TriggeredRule[];
  decision_engine_mode: string;
}

export interface StageTrace {
  stage_index: number;
  stage_name: string;
  status: string;
  duration_ms: number;
  summary: string;
}

export interface AgentExecutionTrace {
  node?: string;
  status: string;
  duration_ms: number;
  summary: string;
  stage_index?: number;
  stage_name?: string;
}

// -------------------------------------------------------------
// 10-STAGE PIPELINE INTERFACES
// -------------------------------------------------------------

export interface Stage1EmailFeatures {
  subject_length: number;
  body_length: number;
  uppercase_ratio: number;
  special_char_ratio: number;
  has_html: boolean;
  html_tag_count: number;
  hidden_element_count: number;
  script_tag_count: number;
  sender_address: string;
  sender_domain: string;
  claimed_display_name: string;
  return_path: string;
  is_display_name_spoofed: boolean;
  is_free_mail_provider: boolean;
  spf_status: string;
  dkim_status: string;
  dmarc_status: string;
  auth_alignment_score: number;
  url_count: number;
  extracted_urls: string[];
  has_ip_literal_url: boolean;
  has_shortened_url: boolean;
  has_punycode_url: boolean;
  has_anchor_mismatch: boolean;
  max_url_entropy: number;
  max_subdomain_depth: number;
  urgency_cue_count: number;
  fear_intimidation_count: number;
  financial_lure_count: number;
  authority_impersonation_count: number;
  credential_harvest_call_count: number;
  tokens: string[];
  raw_feature_vector: number[];
}

export interface Stage2BERTEncoder {
  token_count: number;
  tokens: string[];
  d_model: number;
  cls_embedding: number[];
  sequence_embeddings: number[][];
  semantic_energy: number;
  intent_profile: Record<string, number>;
  model_name: string;
}

export interface TokenCorrelation {
  token_a: string;
  token_b: string;
  attention_weight: number;
  semantic_role: string;
}

export interface Stage3MultiHeadAttention {
  num_heads: number;
  seq_length: number;
  attended_sequence: number[][];
  attention_heatmap_preview: number[][];
  top_token_correlations: TokenCorrelation[];
  mean_attention_entropy: number;
  critical_focus_tokens: string[];
  layer_norm_residual_energy: number;
}

export interface Stage4BiGRU {
  hidden_dim: number;
  bidirectional_dim: number;
  sequence_length: number;
  concatenated_pooled_state: number[];
  forward_state_norm: number;
  backward_state_norm: number;
  temporal_threat_velocity: number;
  step_hidden_magnitudes: number[];
  recurrent_memory_energy: number;
}

export interface ThreatVectorDimensions {
  semantic_urgency_intensity: number;
  brand_impersonation_dissonance: number;
  coercive_sentiment_gradient: number;
  deceptive_url_entropy: number;
  auth_cryptographic_defect: number;
  temporal_escalation_velocity: number;
}

export interface AgentRoutingTriggers {
  trigger_content_agent: boolean;
  trigger_url_agent: boolean;
  trigger_auth_agent: boolean;
  trigger_threat_intel_rag: boolean;
  priority_investigation_mode: string;
}

export interface Stage5FeatureRepresentation {
  neural_composite_risk_score: number;
  confidence_estimate: number;
  threat_dimensions: ThreatVectorDimensions;
  routing_triggers: AgentRoutingTriggers;
  top_attended_tokens: string[];
  unified_embedding_vector: number[];
  subsystem_activations: Record<string, number>;
  representation_summary: string;
}

export interface GraphNodeExecution {
  node_id: string;
  node_name: string;
  status: string;
  duration_ms: number;
  input_summary: string;
  output_summary: string;
  transition_to: string[];
}

export interface Stage6AgenticGraph {
  graph_id: string;
  active_path: string[];
  nodes_executed: GraphNodeExecution[];
  routing_decision: string;
  conditional_branches: Record<string, boolean>;
  graph_latency_ms: number;
}

export interface Stage7MultiAgentInvestigation {
  investigation_id: string;
  total_investigation_latency_ms: number;
  content_findings: ContentRiskOutput;
  url_findings: URLRiskOutput;
  auth_findings: AuthRiskOutput;
  threat_intel_findings: RetrievedEvidence;
  agent_execution_summaries: Record<string, string>;
}

export interface MCPToolCall {
  call_id: string;
  tool_category?: string;
  tool_name: string;
  arguments: Record<string, any>;
  status: string;
  duration_ms: number;
  result: Record<string, any>;
}

export interface MCPExternalToolsTelemetry {
  tools_registered: string[];
  tool_calls_executed: MCPToolCall[];
  dns_verification?: Record<string, any>;
  url_sandbox_results?: Array<Record<string, any>>;
  domain_reputation?: Record<string, any>;
  security_api_threat_feeds?: Record<string, any>;
  containment_actions_available: string[];
  mcp_latency_ms: number;
}

export interface RAGKnowledgeMatch {
  id: string;
  title: string;
  mitre_id: string;
  tactic: string;
  severity: string;
  similarity_score: number;
  match_justification: string;
  phishing_report_summary: string;
  historical_attack_cluster: string;
  recommended_playbook: string;
}

export interface RAGKnowledgeTelemetry {
  threat_intel_summary: string;
  retrieved_reports_count: number;
  top_matched_campaigns: RAGKnowledgeMatch[];
  mitre_attack_tactics: string[];
  historical_pattern_similarity: number;
  rag_latency_ms: number;
}

export interface Stage8MCPRAGOrchestration {
  orchestration_id: string;
  engine_name: string;
  total_orchestration_latency_ms: number;
  mcp_external_tools: MCPExternalToolsTelemetry;
  rag_knowledge_retrieval: RAGKnowledgeTelemetry;
  tool_calls_executed: MCPToolCall[];
  mcp_telemetry_summary: string;
  mcp_protocol_version: string;
}

export interface Stage8MCPTelemetry extends Stage8MCPRAGOrchestration {}

export interface CorroborationItem {
  indicator_title: string;
  confirming_sources: string[];
  confidence_weight: number;
  significance: string;
}

export interface Stage9EvidenceCorrelation {
  fused_correlation_score: number;
  neural_feature_contribution: number;
  multi_agent_contribution: number;
  mcp_tool_contribution: number;
  corroborating_evidence: CorroborationItem[];
  contradicting_evidence: string[];
  primary_attack_killchain_stage: string;
  mitre_attack_matrix: Record<string, string>;
  fusion_latency_ms: number;
  correlation_narrative: string;
}

export interface Stage10DecisionEngine {
  verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
  final_risk_score: number;
  confidence_score: number;
  threat_category: string;
  executive_summary: string;
  key_threat_indicators: string[];
  detailed_soc_analysis: string;
  remediation_playbook: string[];
  rule_overrides_applied: boolean;
  triggered_rules: TriggeredRule[];
  automated_containment_ready: boolean;
  decision_latency_ms: number;
}

export interface OrchestratorPipelineResult {
  analysis_id: string;
  timestamp: string;
  total_latency_ms: number;
  email_metadata: {
    subject: string;
    sender: string;
    to: string;
    return_path: string;
    reply_to: string;
    url_count: number;
    has_html: boolean;
  };
  stage1_email_features?: Stage1EmailFeatures;
  stage2_bert_encoder?: Stage2BERTEncoder;
  stage3_multi_head_attention?: Stage3MultiHeadAttention;
  stage4_bigru?: Stage4BiGRU;
  stage5_feature_representation?: Stage5FeatureRepresentation;
  stage6_agentic_graph?: Stage6AgenticGraph;
  stage7_multi_agent_investigation?: Stage7MultiAgentInvestigation;
  stage8_mcp_telemetry?: Stage8MCPTelemetry;
  stage8_mcp_rag_orchestration?: Stage8MCPRAGOrchestration;
  stage9_evidence_correlation?: Stage9EvidenceCorrelation;
  stage10_decision_engine?: Stage10DecisionEngine;
  content_risk: ContentRiskOutput;
  url_risk: URLRiskOutput;
  auth_risk: AuthRiskOutput;
  retrieved_evidence: RetrievedEvidence;
  fused_evidence: FusedEvidence;
  final_decision: FinalDecisionOutput;
  execution_traces: StageTrace[] | AgentExecutionTrace[];
}

export interface EmailPreset {
  id: string;
  name: string;
  type: 'PHISHING' | 'SUSPICIOUS' | 'SAFE';
  subject: string;
  sender: string;
  return_path: string;
  reply_to: string;
  headers: Record<string, any>;
  body_plain: string;
  urls: string[];
}

export interface ScanStats {
  total_scans: number;
  phishing_count: number;
  suspicious_count: number;
  safe_count: number;
  avg_latency_ms: number;
  threat_percentage: number;
}
