import { OrchestratorPipelineResult } from './agentic';

export type RiskCategory = 'safe' | 'suspicious' | 'phishing';

export interface EmailListItem {
  id: string;
  gmail_id: string;
  thread_id: string;
  sender_name: string;
  sender_email: string;
  recipient: string;
  subject: string;
  snippet: string;
  received_at: string;
  is_unread: boolean;
  has_attachments: boolean;
  risk_category: RiskCategory;
  risk_score: number;
  confidence: string;
}

export interface UrlForensicItem {
  url: string;
  domain: string;
  root_domain?: string;
  anchor_text?: string;
  is_image?: boolean;
  is_ip_address: boolean;
  has_homoglyphs: boolean;
  homoglyph_details: string;
  highlighted_diff?: string;
  has_deceptive_anchor?: boolean;
  deceptive_details?: string;
  canonical_target_brand?: string;
  canonical_target_domain?: string;
  visual_similarity_score?: number;
  hypothesis_distribution?: Record<string, number>;
  primary_hypothesis?: string;
  entropy: number;
  is_reputable?: boolean;
  reputation_status: 'clean' | 'suspicious' | 'blacklisted';
  in_site_dom?: any;
  web_intelligence?: any;
  in_site_summary?: string;
  web_intel_summary?: string;
  flags?: string[];
}

export interface SenderForensic {
  claimed_brand: string | null;
  envelope_domain: string;
  envelope_root_domain?: string;
  highlighted_diff?: string;
  is_domain_mismatch: boolean;
  is_brand_verified?: boolean;
  has_homoglyphs?: boolean;
  is_free_mail: boolean;
  spf_status: string;
  dkim_status: string;
  dmarc_status: string;
  verification_details?: string;
}

export interface ThreatEvidenceItem {
  threat_type: string;
  similarity_score: number;
  threat_source: string;
  confidence: string;
  id?: string;
  title?: string;
  mitre_id?: string;
  tactic?: string;
  match_justification?: string;
}

export interface RAGArchitectureInfo {
  rag_weight: number;
  pretrained_model_weight: number;
  rag_forensic_score: number;
  pretrained_semantic_score: number;
  primary_decision_driver: string;
  retrieved_campaigns?: Array<{
    campaign: string;
    mitre_technique: string;
    threat_class: string;
    similarity_score: number;
    confidence: string;
  }>;
}

export interface DeepThreatVector {
  vector_name: string;
  risk_level: string;
  score: number;
  findings: string[];
  mitre_technique?: string;
}

export interface DeepForensicEvaluation {
  evaluation_id: string;
  deep_threat_score: number;
  threat_severity: string;
  confidence: number;
  primary_attack_vector: string;
  impersonated_brand?: string;
  social_engineering_tactics: string[];
  forensic_vectors: DeepThreatVector[];
  actionable_mitigations: string[];
  deep_reasoning_trace: string[];
  agent_consensus?: Record<string, any>;
}

export interface SecurityAnalysisDetail {
  risk_category: RiskCategory;
  risk_score: number;
  confidence: string;
  latency_ms: number;
  ai_explanation: string;
  executive_summary?: string;
  what_happened?: string;
  why_risky?: string;
  what_to_do?: string;
  whatHappened?: string;
  whyRisky?: string;
  whatToDo?: string;
  key_threat_indicators?: string[];
  remediation_playbook?: string[];
  sender_analysis?: SenderForensic;
  url_analysis?: UrlForensicItem[];
  threat_evidence?: ThreatEvidenceItem[];
  rag_architecture?: RAGArchitectureInfo;
  deep_forensic_evaluation?: DeepForensicEvaluation;
  stage1_email_features?: any;
  stage2_bert_encoder?: any;
  stage3_multi_head_attention?: any;
  stage4_bigru?: any;
  stage5_feature_representation?: any;
  stage6_agentic_graph?: any;
  stage7_multi_agent_investigation?: any;
  stage8_mcp_telemetry?: any;
  stage8_mcp_rag_orchestration?: any;
  stage9_evidence_correlation?: any;
  stage10_decision_engine?: any;
  content_risk?: any;
  url_risk?: any;
  auth_risk?: any;
  retrieved_evidence?: any;
  fused_evidence?: any;
  final_decision?: any;
  execution_traces?: any[];
}

export interface EmailDetail extends EmailListItem {
  body_plain: string;
  body_html: string;
  is_quarantined?: boolean;
  is_sender_blocked?: boolean;
  is_defanged?: boolean;
  action_log?: Array<{
    action: string;
    timestamp: string;
    details: string;
  }>;
  attachments_meta?: Array<{
    filename: string;
    mime_type: string;
    size_bytes: number;
  }>;
  raw_headers: Record<string, any>;
  pipeline_result?: OrchestratorPipelineResult;
  security_analysis: SecurityAnalysisDetail;
}

export interface DashboardStats {
  summary: {
    total_analyzed: number;
    safe_count: number;
    suspicious_count: number;
    phishing_count: number;
    high_risk_count: number;
    inbox_safety_percentage: number;
  };
  risk_distribution: Array<{
    label: string;
    count: number;
    color: string;
  }>;
  recent_threats: Array<{
    id: string;
    sender_name: string;
    sender_email: string;
    subject: string;
    risk_category: RiskCategory;
    risk_score: number;
    received_at: string;
  }>;
  top_targeted_brands: Array<{
    brand: string;
    threat_count: number;
  }>;
}
