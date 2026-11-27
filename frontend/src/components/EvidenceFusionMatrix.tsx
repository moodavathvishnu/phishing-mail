import React from 'react';
import { Layers, PieChart, ShieldAlert, CheckCircle2, AlertCircle, ArrowRight } from 'lucide-react';
import { FusedEvidence } from '../types/agentic';

interface EvidenceFusionMatrixProps {
  fusion: FusedEvidence;
}

export const EvidenceFusionMatrix: React.FC<EvidenceFusionMatrixProps> = ({ fusion }) => {
  return (
    <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl">
      <div className="flex items-center space-x-2.5 mb-4">
        <div className="p-2 rounded-xl bg-indigo-500/15 border border-indigo-500/30 text-indigo-400">
          <Layers className="w-5 h-5" />
        </div>
        <div>
          <h3 className="text-base font-bold text-white">Evidence Fusion Matrix</h3>
          <p className="text-xs text-slate-400">
            Multi-modal dynamic weighting, cross-agent corroboration, and contradiction analysis
          </p>
        </div>
      </div>

      {/* Narrative Synthesis */}
      <div className="bg-slate-900/90 rounded-xl p-4 border border-slate-800 mb-4">
        <div className="text-[11px] font-mono uppercase text-indigo-400 tracking-wider mb-1">
          Fusion Engine Synthesis:
        </div>
        <p className="text-xs text-slate-200 leading-relaxed font-sans">
          {fusion.fusion_narrative}
        </p>
      </div>

      {/* Dynamic Weights & Risk Breakdown */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
        
        {/* Dynamic Weights */}
        <div className="bg-slate-950/80 rounded-xl border border-slate-800 p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400 tracking-wider mb-3 flex items-center justify-between">
            <span>Adaptive Agent Weights</span>
            <span className="text-indigo-400">Σ = 1.0</span>
          </div>

          <div className="space-y-2.5">
            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-purple-300 font-medium">Content Weight</span>
                <span className="font-mono text-white">{(fusion.dynamic_weights.content_weight * 100).toFixed(1)}%</span>
              </div>
              <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
                <div
                  className="h-full bg-purple-500 rounded-full"
                  style={{ width: `${fusion.dynamic_weights.content_weight * 100}%` }}
                ></div>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-sky-300 font-medium">URL Weight</span>
                <span className="font-mono text-white">{(fusion.dynamic_weights.url_weight * 100).toFixed(1)}%</span>
              </div>
              <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
                <div
                  className="h-full bg-sky-500 rounded-full"
                  style={{ width: `${fusion.dynamic_weights.url_weight * 100}%` }}
                ></div>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-amber-300 font-medium">Auth Weight</span>
                <span className="font-mono text-white">{(fusion.dynamic_weights.auth_weight * 100).toFixed(1)}%</span>
              </div>
              <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
                <div
                  className="h-full bg-amber-500 rounded-full"
                  style={{ width: `${fusion.dynamic_weights.auth_weight * 100}%` }}
                ></div>
              </div>
            </div>
          </div>
        </div>

        {/* Risk Contribution Breakdown */}
        <div className="bg-slate-950/80 rounded-xl border border-slate-800 p-4">
          <div className="text-[11px] font-mono uppercase text-slate-400 tracking-wider mb-3">
            Risk Points Contribution
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="bg-slate-900/90 p-2.5 rounded-lg border border-slate-800">
              <div className="text-[10px] text-purple-400 font-mono">Content Risk</div>
              <div className="text-base font-bold font-mono text-white">
                {fusion.risk_breakdown.content_contribution} pts
              </div>
            </div>

            <div className="bg-slate-900/90 p-2.5 rounded-lg border border-slate-800">
              <div className="text-[10px] text-sky-400 font-mono">URL Forensics</div>
              <div className="text-base font-bold font-mono text-white">
                {fusion.risk_breakdown.url_contribution} pts
              </div>
            </div>

            <div className="bg-slate-900/90 p-2.5 rounded-lg border border-slate-800">
              <div className="text-[10px] text-amber-400 font-mono">Header Auth</div>
              <div className="text-base font-bold font-mono text-white">
                {fusion.risk_breakdown.auth_contribution} pts
              </div>
            </div>

            <div className="bg-slate-900/90 p-2.5 rounded-lg border border-slate-800">
              <div className="text-[10px] text-emerald-400 font-mono">Threat RAG Boost</div>
              <div className="text-base font-bold font-mono text-white">
                +{fusion.risk_breakdown.rag_boost_contribution} pts
              </div>
            </div>
          </div>

          <div className="mt-3 pt-2 border-t border-slate-800 flex justify-between items-center text-xs">
            <span className="text-slate-400">Total Fused Score:</span>
            <span className="font-mono text-sm font-extrabold text-indigo-400">
              {fusion.fused_composite_risk_score} / 100
            </span>
          </div>
        </div>

      </div>

      {/* Corroborations and Contradictions */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        
        {/* Corroborations */}
        <div className="bg-slate-950/80 rounded-xl border border-slate-800 p-4">
          <div className="text-[11px] font-mono uppercase text-emerald-400 tracking-wider mb-2 flex items-center space-x-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>Corroborating Risk Signals ({fusion.corroborating_findings.length})</span>
          </div>
          {fusion.corroborating_findings.length > 0 ? (
            <ul className="space-y-1.5 text-xs text-slate-300">
              {fusion.corroborating_findings.map((item, idx) => (
                <li key={idx} className="flex items-start space-x-2">
                  <span className="text-emerald-400 font-bold">•</span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-500 italic">No cross-agent reinforcing threat signals detected.</p>
          )}
        </div>

        {/* Contradictions */}
        <div className="bg-slate-950/80 rounded-xl border border-slate-800 p-4">
          <div className="text-[11px] font-mono uppercase text-amber-400 tracking-wider mb-2 flex items-center space-x-1.5">
            <AlertCircle className="w-3.5 h-3.5 text-amber-400" />
            <span>Contradicting / Mitigating Factors ({fusion.contradicting_findings.length})</span>
          </div>
          {fusion.contradicting_findings.length > 0 ? (
            <ul className="space-y-1.5 text-xs text-slate-300">
              {fusion.contradicting_findings.map((item, idx) => (
                <li key={idx} className="flex items-start space-x-2">
                  <span className="text-amber-400 font-bold">•</span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-500 italic">No mitigating contradictions found (evidence is unanimous).</p>
          )}
        </div>

      </div>
    </div>
  );
};
