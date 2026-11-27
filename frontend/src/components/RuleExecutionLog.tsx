import React from 'react';
import { ShieldAlert, CheckCircle2, AlertTriangle, ShieldX, Terminal, Cpu } from 'lucide-react';
import { FinalDecisionOutput, TriggeredRule } from '../types/agentic';

interface RuleExecutionLogProps {
  decision: FinalDecisionOutput;
}

export const RuleExecutionLog: React.FC<RuleExecutionLogProps> = ({ decision }) => {
  return (
    <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center space-x-2.5">
          <div className="p-2 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400">
            <Terminal className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-white">Rule Gatekeepers & Decision Audit</h3>
            <p className="text-xs text-slate-400">
              Deterministic cybersecurity policies and LLM synthesis chain of custody
            </p>
          </div>
        </div>

        <span className="text-xs font-mono px-3 py-1 rounded-full bg-slate-900 text-slate-300 border border-slate-800">
          Mode: {decision.decision_engine_mode}
        </span>
      </div>

      {/* Triggered Gatekeeper Rules */}
      <div className="mb-4">
        <div className="text-[11px] font-mono uppercase text-slate-400 tracking-wider mb-2">
          Triggered Hard Security Rules ({decision.triggered_rules.length})
        </div>

        {decision.triggered_rules.length > 0 ? (
          <div className="space-y-2">
            {decision.triggered_rules.map((rule: TriggeredRule, idx: number) => (
              <div
                key={idx}
                className="bg-slate-950/80 rounded-xl border border-slate-800 p-3 flex items-start justify-between gap-3 text-xs"
              >
                <div className="flex items-start space-x-2.5">
                  <ShieldAlert className="w-4 h-4 text-rose-400 flex-shrink-0 mt-0.5" />
                  <div>
                    <div className="flex items-center space-x-2 font-mono">
                      <span className="font-bold text-slate-100">{rule.rule_id}: {rule.rule_name}</span>
                    </div>
                    <p className="text-slate-400 text-xs mt-0.5">{rule.description}</p>
                  </div>
                </div>

                <div className="text-right flex-shrink-0 font-mono text-[10px]">
                  <span className={`px-2 py-0.5 rounded border ${
                    rule.severity === 'CRITICAL' ? 'bg-red-500/20 text-red-300 border-red-500/40' :
                    rule.severity === 'HIGH' ? 'bg-amber-500/20 text-amber-300 border-amber-500/40' :
                    'bg-slate-800 text-slate-300 border-slate-700'
                  }`}>
                    {rule.action}
                  </span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-3 bg-slate-950/60 rounded-xl border border-slate-800 text-xs text-slate-400">
            No hard override rules triggered. Decision synthesized directly through Evidence Fusion & LLM Reasoning.
          </div>
        )}
      </div>

      {/* Detailed SOC Deep-Dive Analysis */}
      <div className="bg-slate-950/90 rounded-xl border border-slate-800 p-4">
        <div className="text-[11px] font-mono uppercase text-cyan-400 tracking-wider mb-2 flex items-center space-x-1.5">
          <Cpu className="w-3.5 h-3.5 text-cyan-400" />
          <span>SOC Deep Technical Reasoning:</span>
        </div>
        <p className="text-xs text-slate-200 leading-relaxed font-sans whitespace-pre-line">
          {decision.detailed_soc_analysis}
        </p>
      </div>
    </div>
  );
};
