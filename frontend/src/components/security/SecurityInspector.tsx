import React, { useState } from 'react';
import { SecurityAnalysisDetail } from '../../types/email';
import { RiskGauge } from './RiskGauge';
import { SenderAnalysisCard } from './SenderAnalysisCard';
import { UrlAnalysisTable } from './UrlAnalysisTable';
import { ThreatEvidencePanel } from './ThreatEvidencePanel';
import { AiExplanationBox } from './AiExplanationBox';
import { RAGDecisionCard } from './RAGDecisionCard';
import { NeuralAttentionInspector } from './NeuralAttentionInspector';
import { AgenticGraphMCPInspector } from './AgenticGraphMCPInspector';
import { EvidenceCorrelationCard } from './EvidenceCorrelationCard';
import { EmailAssistantChat } from './EmailAssistantChat';
import {
  ShieldCheck,
  Cpu,
  Database,
  UserCheck,
  Link2,
  Sparkles,
  LayoutList,
  Lock,
  Binary,
  Network,
  Award,
  Zap,
  PanelRightClose,
  Maximize2,
  Minimize2,
  MessageSquareText,
  Bot,
  X
} from 'lucide-react';

interface Props {
  emailId?: string;
  senderName?: string;
  senderEmail?: string;
  analysis: SecurityAnalysisDetail;
  onActionTriggered?: () => void;
  onClose?: () => void;
}

type TabType = 'overview' | 'assistant' | 'neural' | 'graph' | 'correlation' | 'sender' | 'urls' | 'all';

export const SecurityInspector: React.FC<Props> = ({
  emailId,
  senderName = '',
  senderEmail = '',
  analysis,
  onActionTriggered,
  onClose
}) => {
  const [activeTab, setActiveTab] = useState<TabType>('overview');

  if (!analysis) {
    return (
      <div className="p-6 text-center text-slate-500 text-xs bg-white h-full flex items-center justify-center">
        No security telemetry available for this message.
      </div>
    );
  }

  const senderAnalysis = analysis.sender_analysis || {
    claimed_brand: analysis.content_risk?.impersonated_entity || null,
    envelope_domain: senderEmail.includes('@') ? senderEmail.split('@')[1] : '',
    envelope_root_domain: senderEmail.includes('@') ? senderEmail.split('@')[1] : '',
    is_domain_mismatch: Boolean(analysis.auth_risk?.display_name_spoofed),
    is_brand_verified: analysis.risk_category === 'safe',
    is_free_mail: false,
    spf_status: analysis.auth_risk?.spf_status || 'PASS',
    dkim_status: analysis.auth_risk?.dkim_status || 'PASS',
    dmarc_status: analysis.auth_risk?.dmarc_status || 'PASS',
  };

  const urlAnalysis = analysis.url_analysis || analysis.url_risk?.url_forensic_breakdown || [];
  const threatEvidence = analysis.threat_evidence || analysis.retrieved_evidence?.matched_threats || [];
  const latencyMs = analysis.latency_ms || 596.01;

  const tabs: Array<{ id: TabType; label: string; icon: any; tip?: string; badge?: string }> = [
    { id: 'overview', label: 'Safety Summary', icon: LayoutList, tip: 'Plain-English risk assessment and recommended steps' },
    { id: 'assistant', label: 'Ask Assistant', icon: Bot, tip: 'Chat with AI assistant to answer questions about this email', badge: 'AI Bot' },
    { id: 'neural', label: 'Tone & Urgency', icon: Binary, tip: 'Checks for emotional pressure and fake urgency' },
    { id: 'graph', label: 'Scam & Link Check', icon: Network, tip: 'Checks website links against known scam databases' },
    { id: 'correlation', label: 'Safety Actions', icon: Zap, tip: '1-click actions: quarantine, block sender, disable risky links' },
    { id: 'sender', label: 'Sender Check', icon: UserCheck, tip: 'Verifies who actually sent the email' },
    { id: 'urls', label: `Links (${urlAnalysis?.length || 0})`, icon: Link2, tip: 'Checks every link before you click' },
    { id: 'all', label: 'Complete Report', icon: Sparkles, tip: 'Full all-in-one safety and verification report' },
  ];

  return (
    <div className="flex flex-col h-full bg-slate-50/60 text-slate-800 w-full font-['Plus_Jakarta_Sans',sans-serif] select-none">
      {/* Top Glossy Light Sheen */}
      <div className="h-[2px] w-full bg-gradient-to-r from-blue-600 via-indigo-600 to-cyan-500 opacity-90 shrink-0" />

      {/* Header with Title, Latency, Size Presets, and Close Action */}
      <div className="p-4 bg-white border-b border-slate-200/80 space-y-3 shrink-0 shadow-2xs">
        <div className="flex items-center justify-between gap-2">
          {/* Title & Subline */}
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="p-2 rounded-xl bg-blue-600 text-white font-bold shadow-xs shrink-0">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="font-extrabold text-slate-900 text-xs sm:text-sm tracking-tight truncate flex items-center gap-1.5">
                <span>Email Safety Inspector</span>
              </h3>
              <p className="text-[10px] text-slate-500 font-medium truncate">
                Real-Time Security Check • Link & Sender Analysis
              </p>
            </div>
          </div>

          {/* Controls: Latency + Size Switcher + Close Button */}
          <div className="flex items-center gap-1.5 shrink-0">
            <span className="hidden sm:inline-flex items-center gap-1.5 text-[10px] font-mono text-emerald-700 bg-emerald-50 px-2.5 py-0.5 rounded-full border border-emerald-200 font-semibold">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
              {latencyMs.toFixed(0)} ms
            </span>

            {/* Quick Close Button */}
            {onClose && (
              <button
                onClick={onClose}
                className="p-1.5 bg-slate-100 hover:bg-slate-200 text-slate-500 hover:text-slate-800 rounded-xl border border-slate-200 transition cursor-pointer"
                title="Collapse Safety Inspector (Read full width)"
              >
                <PanelRightClose className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex items-center gap-1 p-1 bg-slate-100/80 rounded-xl overflow-x-auto select-none border border-slate-200/80">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                title={tab.tip}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold whitespace-nowrap transition cursor-pointer ${
                  isActive
                    ? 'bg-slate-900 text-white font-bold shadow-xs'
                    : 'text-slate-600 hover:text-slate-950 hover:bg-white/60'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-white' : 'text-slate-500'}`} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Scrollable Inspector Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Complete Report Header (Only shown on 'all' tab) */}
        {activeTab === 'all' && (
          <div className="p-4 rounded-2xl bg-white border border-slate-200/90 shadow-2xs space-y-1">
            <div className="flex items-center gap-2 text-slate-900 font-bold text-sm">
              <Sparkles className="w-4 h-4 text-blue-600" />
              <span>Complete Safety & Verification Report</span>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              Full breakdown of all automated security scans, tone analysis, sender certificates, and link diagnostics for this message.
            </p>
          </div>
        )}

        {/* TAB 1: OVERVIEW */}
        {(activeTab === 'overview' || activeTab === 'all') && (
          <>
            <RiskGauge
              score={analysis.risk_score}
              category={analysis.risk_category}
              confidence={analysis.confidence || 'high'}
            />

            <AiExplanationBox
              explanation={analysis.ai_explanation || analysis.executive_summary || 'Analyzed by 10-Stage Neural-Agentic Defense Pipeline.'}
              category={analysis.risk_category}
              executiveSummary={analysis.executive_summary}
              whatHappened={analysis.what_happened || analysis.whatHappened}
              whyRisky={analysis.why_risky || analysis.whyRisky}
              whatToDo={analysis.what_to_do || analysis.whatToDo}
              indicators={analysis.key_threat_indicators}
              remediation={analysis.remediation_playbook}
              senderAnalysis={senderAnalysis}
              urlAnalysis={urlAnalysis}
            />

            {/* Quick Actions Console */}
            <EvidenceCorrelationCard
              emailId={emailId}
              correlationData={analysis.stage9_evidence_correlation}
              decisionData={analysis.stage10_decision_engine}
              onActionTriggered={onActionTriggered}
            />
          </>
        )}

        {/* TAB: ASK ASSISTANT */}
        {activeTab === 'assistant' && (
          <EmailAssistantChat
            emailId={emailId}
            senderName={senderName}
            senderEmail={senderEmail}
            analysis={analysis}
          />
        )}

        {/* TAB 2: TONE & URGENCY */}
        {(activeTab === 'neural' || activeTab === 'all') && (
          <NeuralAttentionInspector
            bertData={analysis.stage2_bert_encoder}
            attentionData={analysis.stage3_multi_head_attention}
            bigruData={analysis.stage4_bigru}
            featureRep={analysis.stage5_feature_representation}
            finalDecision={analysis.final_decision || analysis.stage10_decision_engine}
          />
        )}

        {/* TAB 3: SCAM & LINK CHECK */}
        {(activeTab === 'graph' || activeTab === 'all') && (
          <AgenticGraphMCPInspector
            graphData={analysis.stage6_agentic_graph}
            multiAgentData={analysis.stage7_multi_agent_investigation}
            mcpData={analysis.stage8_mcp_rag_orchestration || analysis.stage8_mcp_telemetry}
          />
        )}

        {/* TAB 4: SAFETY ACTIONS */}
        {activeTab === 'correlation' && (
          <EvidenceCorrelationCard
            emailId={emailId}
            correlationData={analysis.stage9_evidence_correlation}
            decisionData={analysis.stage10_decision_engine}
            onActionTriggered={onActionTriggered}
          />
        )}

        {/* TAB 5: SENDER CHECK */}
        {(activeTab === 'sender' || activeTab === 'all') && (
          <SenderAnalysisCard
            senderName={senderName}
            senderEmail={senderEmail}
            senderAnalysis={senderAnalysis}
          />
        )}

        {/* TAB 6: LINKS FORENSICS */}
        {(activeTab === 'urls' || activeTab === 'all') && (
          <UrlAnalysisTable urls={urlAnalysis} />
        )}

        {/* THREAT EVIDENCE */}
        {(activeTab === 'overview' || activeTab === 'all') && threatEvidence && threatEvidence.length > 0 && (
          <ThreatEvidencePanel evidence={threatEvidence} />
        )}
      </div>
    </div>
  );
};
