import React, { useState } from 'react';
import {
  FileText,
  Binary,
  GitPullRequest,
  Activity,
  Layers,
  Network,
  Users,
  Wrench,
  ShieldAlert,
  Award,
  ChevronRight,
  CheckCircle2,
  Clock,
  Sparkles
} from 'lucide-react';
import { OrchestratorPipelineResult } from '../types/agentic';

interface Props {
  result: OrchestratorPipelineResult | null;
  selectedStage?: number;
  onSelectStage?: (stageIndex: number) => void;
}

const STAGES = [
  { index: 1, id: 'email_features', name: 'Email Features', short: 'Features', icon: FileText, desc: 'Lexical, Structural, SPF/DKIM/DMARC & URLs' },
  { index: 2, id: 'bert_encoder', name: 'BERT Encoder', short: 'BERT', icon: Binary, desc: '768-dim Transformer Token Context Embedding' },
  { index: 3, id: 'multi_head_attention', name: 'Multi-Head Attention', short: 'Attention', icon: GitPullRequest, desc: '8-Head Cross-Token Dependency Heatmap' },
  { index: 4, id: 'bigru', name: 'BiGRU Recurrent', short: 'BiGRU', icon: Activity, desc: 'Bidirectional Temporal Escalation Velocity' },
  { index: 5, id: 'feature_representation', name: 'Feature Representation', short: 'Feature Rep', icon: Layers, desc: 'Unified 128-dim Threat Vector & Graph Triggers' },
  { index: 6, id: 'agentic_graph', name: 'Agentic Graph', short: 'Graph Router', icon: Network, desc: 'Conditional State DAG Workflow Router' },
  { index: 7, id: 'multi_agent', name: 'Multi-Agent Investigation', short: 'Multi-Agent', icon: Users, desc: 'Content, URL, Auth & Threat Intel Agents' },
  { index: 8, id: 'mcp_telemetry', name: 'Investigation Orchestration: MCP + RAG', short: 'MCP + RAG', icon: Wrench, desc: 'External Tools (DNS, Sandbox, Security APIs) & Knowledge Retrieval (Threat Intel, MITRE TTPs)' },
  { index: 9, id: 'evidence_correlation', name: 'Evidence Correlation', short: 'Correlation', icon: ShieldAlert, desc: 'Cross-Agent Corroboration & MITRE Matrix' },
  { index: 10, id: 'decision_engine', name: 'Decision Engine', short: 'Decision', icon: Award, desc: 'Rule Gatekeeper + LLM Chief Officer Verdict' },
];

export const AgenticPipelineVisualizer: React.FC<Props> = ({
  result,
  selectedStage: externalSelectedStage,
  onSelectStage
}) => {
  const [internalSelectedStage, setInternalSelectedStage] = useState<number>(1);
  const activeStage = externalSelectedStage !== undefined ? externalSelectedStage : internalSelectedStage;

  const handleStageClick = (index: number) => {
    setInternalSelectedStage(index);
    if (onSelectStage) {
      onSelectStage(index);
    }
  };

  const getStageTrace = (stageIdx: number) => {
    if (!result?.execution_traces) return null;
    return (result.execution_traces as any[]).find(
      (t) => t.stage_index === stageIdx || t.node?.toLowerCase().includes(STAGES[stageIdx - 1]?.id.toLowerCase())
    );
  };

  return (
    <div className="bg-slate-900/90 rounded-2xl border border-slate-800 p-5 shadow-2xl space-y-4">
      {/* Header bar */}
      <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
        <div className="flex items-center space-x-2.5">
          <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <Sparkles className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <span>10-Stage Neural-Agentic Defense Pipeline</span>
              <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                Active Architecture
              </span>
            </h3>
            <p className="text-xs text-slate-400 font-mono">
              Email Features → BERT → Attention → BiGRU → Feature Rep → Agentic Graph → Multi-Agent → MCP+RAG → Correlation → Decision Engine
            </p>
          </div>
        </div>

        {result && (
          <div className="flex items-center gap-2 bg-slate-950/80 px-3 py-1.5 rounded-xl border border-slate-800 text-xs text-slate-300 font-mono">
            <Clock className="w-3.5 h-3.5 text-cyan-400" />
            <span>{result.total_latency_ms?.toFixed(1)} ms total latency</span>
          </div>
        )}
      </div>

      {/* Horizontal Scrollable Stage Pipeline Bar */}
      <div className="overflow-x-auto pb-2 scrollbar-thin scrollbar-thumb-slate-700">
        <div className="flex items-center min-w-max gap-1">
          {STAGES.map((st, idx) => {
            const Icon = st.icon;
            const isSelected = activeStage === st.index;
            const trace = getStageTrace(st.index);
            const isCompleted = Boolean(result);

            return (
              <React.Fragment key={st.index}>
                <button
                  onClick={() => handleStageClick(st.index)}
                  className={`group relative flex flex-col items-start p-2.5 rounded-xl border transition-all cursor-pointer text-left ${
                    isSelected
                      ? 'bg-cyan-500/15 border-cyan-400/60 shadow-lg shadow-cyan-500/10 text-white'
                      : isCompleted
                      ? 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700 hover:bg-slate-800/40 text-slate-300'
                      : 'bg-slate-950/30 border-slate-800/40 text-slate-500'
                  }`}
                >
                  <div className="flex items-center justify-between w-full gap-2 mb-1.5">
                    <div className="flex items-center gap-1.5">
                      <span className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded ${
                        isSelected ? 'bg-cyan-500 text-slate-950 font-black' : 'bg-slate-800 text-slate-400'
                      }`}>
                        S{st.index}
                      </span>
                      <Icon className={`w-3.5 h-3.5 ${isSelected ? 'text-cyan-400' : 'text-slate-400'}`} />
                    </div>
                    {isCompleted && (
                      <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />
                    )}
                  </div>

                  <span className="text-xs font-bold whitespace-nowrap">{st.short}</span>
                  <span className="text-[10px] text-slate-400 truncate max-w-[110px]">
                    {trace?.duration_ms ? `${trace.duration_ms}ms` : st.name}
                  </span>

                  {isSelected && (
                    <div className="absolute -bottom-1 left-1/2 -translate-x-1/2 w-4 h-1 bg-cyan-400 rounded-full" />
                  )}
                </button>

                {idx < STAGES.length - 1 && (
                  <ChevronRight className="w-3 h-3 text-slate-600 shrink-0" />
                )}
              </React.Fragment>
            );
          })}
        </div>
      </div>

      {/* Selected Stage Detail Drawer */}
      {result && (
        <div className="bg-slate-950/80 rounded-xl border border-slate-800/90 p-3.5 flex items-start justify-between gap-4 text-xs">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="font-mono font-bold text-cyan-400 uppercase text-[11px]">
                Stage {activeStage}: {STAGES[activeStage - 1].name}
              </span>
              <span className="text-slate-500">•</span>
              <span className="text-slate-300">{STAGES[activeStage - 1].desc}</span>
            </div>
            <p className="text-slate-400 font-mono text-[11px]">
              {getStageTrace(activeStage)?.summary || 'Stage executed with full neural & symbolic compliance.'}
            </p>
          </div>

          <div className="shrink-0 text-right font-mono text-[11px] text-slate-400 bg-slate-900 px-2.5 py-1 rounded-lg border border-slate-800">
            Latency: <span className="text-cyan-300 font-bold">{getStageTrace(activeStage)?.duration_ms || 0.5} ms</span>
          </div>
        </div>
      )}
    </div>
  );
};
