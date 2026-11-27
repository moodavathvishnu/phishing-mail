import React, { useState, useEffect } from 'react';
import { AgenticPipelineVisualizer } from '../components/AgenticPipelineVisualizer';
import { EmailInputCard } from '../components/EmailInputCard';
import { VerdictBanner } from '../components/VerdictBanner';
import { NeuralAttentionInspector } from '../components/security/NeuralAttentionInspector';
import { AgenticGraphMCPInspector } from '../components/security/AgenticGraphMCPInspector';
import { EvidenceCorrelationCard } from '../components/security/EvidenceCorrelationCard';
import { AgentFindingsGrid } from '../components/AgentFindingsGrid';
import { ThreatIntelRAGPanel } from '../components/ThreatIntelRAGPanel';
import { EvidenceFusionMatrix } from '../components/EvidenceFusionMatrix';
import { RuleExecutionLog } from '../components/RuleExecutionLog';
import { RemediationPlaybook } from '../components/RemediationPlaybook';
import { OrchestratorPipelineResult } from '../types/agentic';
import { analyzeEmail } from '../services/api';
import { Binary, Network, ShieldCheck, ShieldAlert, AlertTriangle, X, ArrowDown } from 'lucide-react';

export const LiveAnalyzerView: React.FC = () => {
  const [result, setResult] = useState<OrchestratorPipelineResult | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [selectedStage, setSelectedStage] = useState<number>(1);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isResultPopupOpen, setIsResultPopupOpen] = useState(false);

  useEffect(() => {
    if (!isResultPopupOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsResultPopupOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isResultPopupOpen]);

  const handleAnalyze = async (data: {
    subject: string;
    sender: string;
    return_path: string;
    reply_to: string;
    body_plain: string;
    raw_eml?: string;
  }) => {
    setIsLoading(true);
    setErrorMessage(null);
    try {
      const res = await analyzeEmail({
        subject: data.subject,
        sender: data.sender,
        return_path: data.return_path,
        reply_to: data.reply_to,
        body_plain: data.body_plain,
        raw_eml: data.raw_eml
      });
      setResult(res);
      setSelectedStage(10);
      setIsResultPopupOpen(true);
    } catch (err: any) {
      console.error(err);
      setErrorMessage(err.response?.data?.detail || 'Failed to complete 10-stage agentic email analysis.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleViewFullBreakdown = () => {
    setIsResultPopupOpen(false);
    setTimeout(() => {
      document.getElementById('lab-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 80);
  };

  return (
    <div className="h-full overflow-y-auto max-w-6xl space-y-6 pr-2">
      {/* Top Banner */}
      <div className="bg-white border border-slate-200/90 rounded-3xl p-6 shadow-2xs relative overflow-hidden">
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700 text-[11px] font-bold uppercase tracking-wider">
              Live Threat Lab
            </span>
            <span className="px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-700 text-[11px] font-mono font-semibold">
              10-Stage Neural-Agentic Pipeline
            </span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-extrabold text-slate-900 tracking-tight">
            Agentic Phishing Defense Layer 2.0
          </h1>
          <p className="text-xs text-slate-500 max-w-4xl leading-relaxed font-mono">
            Email Features → BERT Encoder → Multi-Head Attention → BiGRU → Feature Representation → Agentic Graph → Multi-Agent Investigation → MCP → Evidence Correlation → Decision Engine
          </p>
        </div>
      </div>

      {/* Error Alert if any */}
      {errorMessage && (
        <div className="p-4 rounded-2xl bg-red-50 border border-red-200 text-red-700 text-xs font-medium">
          <strong>Analysis Error: </strong> {errorMessage}
        </div>
      )}

      {/* Input Form Card */}
      <EmailInputCard onAnalyze={handleAnalyze} isLoading={isLoading} />

      {/* 10-Stage Architecture Visualizer Flow */}
      <AgenticPipelineVisualizer
        result={result}
        selectedStage={selectedStage}
        onSelectStage={setSelectedStage}
      />

      {/* Analysis Results Display */}
      {result && (
        <div id="lab-results" className="space-y-8 animate-in fade-in duration-500">
          {/* 1. Final Verdict Hero Banner */}
          <VerdictBanner decision={result.final_decision} />

          {/* 2. Neural & Attention Deep Dive (Stages 2, 3, 4, 5) */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <Binary className="w-4 h-4 text-blue-600" />
              <span>Neural-Semantic Representation &amp; Attention Layer (Stages 2 - 5)</span>
            </h3>
            <NeuralAttentionInspector
              bertData={result.stage2_bert_encoder}
              attentionData={result.stage3_multi_head_attention}
              bigruData={result.stage4_bigru}
              featureRep={result.stage5_feature_representation}
              finalDecision={result.final_decision}
            />
          </div>

          {/* 3. Agentic Graph & MCP Tools (Stages 6 - 8) */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <Network className="w-4 h-4 text-emerald-600" />
              <span>Agentic Graph &amp; MCP Tool Execution Layer (Stages 6 - 8)</span>
            </h3>
            <AgenticGraphMCPInspector
              graphData={result.stage6_agentic_graph}
              multiAgentData={result.stage7_multi_agent_investigation}
              mcpData={result.stage8_mcp_rag_orchestration || result.stage8_mcp_telemetry}
            />
          </div>

          {/* 4. Evidence Correlation & Decision Engine (Stages 9 - 10) */}
          <div className="space-y-2">
            <h3 className="text-sm font-bold text-slate-900 uppercase tracking-wider flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-red-600" />
              <span>Cross-Agent Correlation Matrix &amp; Incident Response (Stages 9 - 10)</span>
            </h3>
            <EvidenceCorrelationCard
              correlationData={result.stage9_evidence_correlation}
              decisionData={result.stage10_decision_engine}
            />
          </div>

          {/* 5. Threat Intel RAG & Evidence Fusion Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <ThreatIntelRAGPanel evidence={result.retrieved_evidence} />
            <EvidenceFusionMatrix fusion={result.fused_evidence} />
          </div>

          {/* 6. Rule Gatekeepers */}
          <RuleExecutionLog decision={result.final_decision} />
        </div>
      )}

      {/* Apple-Style Instant Detection Result Popup */}
      {result && isResultPopupOpen && (
        <div
          onClick={() => setIsResultPopupOpen(false)}
          className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-md flex items-center justify-center p-4 animate-in fade-in duration-200"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-white rounded-[28px] border border-slate-200/90 shadow-[0_30px_90px_rgba(15,23,42,0.28)] max-w-2xl w-full max-h-[90vh] overflow-y-auto p-6 sm:p-8 space-y-5"
          >
            {(() => {
              const d = result.final_decision as any;
              const s10 = result.stage10_decision_engine as any;
              const whatHappened = s10?.what_happened || d.what_happened || d.executive_summary;
              const whyRisky = s10?.why_risky || d.why_risky;
              const whatToDo = s10?.what_to_do || d.what_to_do;
              const isPhish = d.verdict === 'PHISHING';
              const isSusp = d.verdict === 'SUSPICIOUS';
              const badgeCls = isPhish
                ? 'bg-red-50 text-red-700 border-red-200'
                : isSusp
                ? 'bg-amber-50 text-amber-800 border-amber-200'
                : 'bg-emerald-50 text-emerald-700 border-emerald-200';
              const iconBg = isPhish
                ? 'bg-red-50 text-red-600 border-red-200'
                : isSusp
                ? 'bg-amber-50 text-amber-600 border-amber-200'
                : 'bg-emerald-50 text-emerald-600 border-emerald-200';
              const headline = isPhish
                ? 'Phishing Threat Detected'
                : isSusp
                ? 'Suspicious Email — Exercise Caution'
                : 'Verified Legitimate Email';

              return (
                <>
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-start gap-3.5">
                      <div className={`w-12 h-12 rounded-2xl border flex items-center justify-center shrink-0 ${iconBg}`}>
                        {isPhish ? (
                          <ShieldAlert className="w-6 h-6" />
                        ) : isSusp ? (
                          <AlertTriangle className="w-6 h-6" />
                        ) : (
                          <ShieldCheck className="w-6 h-6" />
                        )}
                      </div>
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${badgeCls}`}>
                            {d.verdict}
                          </span>
                          <span className="text-[11px] font-mono text-slate-500">
                            {d.threat_category}
                          </span>
                        </div>
                        <h3 className="text-xl font-extrabold text-slate-950 tracking-tight">
                          {headline}
                        </h3>
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => setIsResultPopupOpen(false)}
                      className="p-2 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-500 hover:text-slate-900 transition cursor-pointer"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>

                  {/* Key Metrics Strip */}
                  <div className="grid grid-cols-3 gap-3">
                    <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200/80 text-center">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Risk Score
                      </div>
                      <div className="text-xl font-black font-mono text-slate-900 mt-0.5">
                        {Math.round(d.risk_score)}
                        <span className="text-xs font-normal text-slate-400">/100</span>
                      </div>
                    </div>
                    <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200/80 text-center">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Confidence
                      </div>
                      <div className="text-xl font-black font-mono text-slate-900 mt-0.5">
                        {Math.round(d.confidence_score)}%
                      </div>
                    </div>
                    <div className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200/80 text-center">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Scan Time
                      </div>
                      <div className="text-xl font-black font-mono text-slate-900 mt-0.5">
                        {Math.round(result.total_latency_ms)}
                        <span className="text-xs font-normal text-slate-400">ms</span>
                      </div>
                    </div>
                  </div>

                  {/* Plain-English Breakdown */}
                  <div className="space-y-2.5 text-xs">
                    {whatHappened && (
                      <div className="p-3.5 rounded-2xl bg-[#FBFBFD] border border-slate-200/80">
                        <div className="font-bold text-slate-900 mb-1">What happened</div>
                        <p className="text-slate-600 leading-relaxed">{whatHappened}</p>
                      </div>
                    )}
                    {whyRisky && (
                      <div className="p-3.5 rounded-2xl bg-[#FBFBFD] border border-slate-200/80">
                        <div className="font-bold text-slate-900 mb-1">Why it matters</div>
                        <p className="text-slate-600 leading-relaxed">{whyRisky}</p>
                      </div>
                    )}
                    {whatToDo && (
                      <div className="p-3.5 rounded-2xl bg-blue-50/70 border border-blue-200/80">
                        <div className="font-bold text-blue-950 mb-1">Recommended action</div>
                        <p className="text-blue-900 leading-relaxed">{whatToDo}</p>
                      </div>
                    )}
                  </div>

                  {d.key_threat_indicators && d.key_threat_indicators.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                        Top Signals
                      </div>
                      <ul className="space-y-1 text-xs text-slate-600">
                        {d.key_threat_indicators.slice(0, 3).map((ind, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <span className="w-1.5 h-1.5 rounded-full bg-slate-400 mt-1.5 shrink-0" />
                            <span>{ind}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="pt-2 flex flex-col sm:flex-row items-center justify-end gap-2.5 border-t border-slate-100">
                    <button
                      type="button"
                      onClick={() => setIsResultPopupOpen(false)}
                      className="w-full sm:w-auto px-5 py-2.5 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold transition cursor-pointer"
                    >
                      Close
                    </button>
                    <button
                      type="button"
                      onClick={handleViewFullBreakdown}
                      className="w-full sm:w-auto inline-flex items-center justify-center gap-1.5 px-5 py-2.5 rounded-full bg-slate-950 hover:bg-slate-800 text-white text-xs font-bold shadow-xs transition cursor-pointer"
                    >
                      <span>View Full 10-Stage Breakdown</span>
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </>
              );
            })()}
          </div>
        </div>
      )}

    </div>
  );
};
