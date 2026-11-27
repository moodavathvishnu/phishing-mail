import React from 'react';
import { Database, ShieldAlert, FileText, CheckCircle2, ChevronRight, Zap } from 'lucide-react';
import { RetrievedEvidence } from '../types/agentic';

interface ThreatIntelRAGPanelProps {
  evidence: RetrievedEvidence;
}

export const ThreatIntelRAGPanel: React.FC<ThreatIntelRAGPanelProps> = ({ evidence }) => {
  return (
    <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
        <div className="flex items-center space-x-2.5">
          <div className="p-2 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
            <Database className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-white">Threat Intelligence RAG Engine</h3>
            <p className="text-xs text-slate-400">
              Correlated against active MITRE ATT&CK T1566 Phishing campaigns and adversary TTPs
            </p>
          </div>
        </div>

        {evidence.top_similarity_score > 0 && (
          <div className="bg-emerald-950/40 border border-emerald-500/40 text-emerald-300 px-3 py-1 rounded-full text-xs font-mono font-bold flex items-center space-x-1.5 self-start">
            <Zap className="w-3.5 h-3.5 text-emerald-400" />
            <span>Top Match: {Math.round(evidence.top_similarity_score * 100)}% Similarity</span>
          </div>
        )}
      </div>

      {/* RAG Executive Summary Box */}
      <div className="bg-slate-900/90 rounded-xl p-4 border border-slate-800 mb-4">
        <div className="text-[11px] font-mono uppercase text-emerald-400 tracking-wider mb-1 flex items-center space-x-1">
          <span>Threat Intelligence Synthesis:</span>
        </div>
        <p className="text-xs text-slate-200 leading-relaxed font-sans">
          {evidence.threat_intel_summary}
        </p>
      </div>

      {/* Matched Threat Profiles */}
      <div className="space-y-3">
        <div className="text-[11px] font-mono uppercase text-slate-400 tracking-wider">
          Retrieved Campaign Dossiers ({evidence.matched_threats.length})
        </div>

        {evidence.matched_threats.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {evidence.matched_threats.map((threat) => (
              <div
                key={threat.id}
                className="bg-slate-950/80 rounded-xl border border-slate-800 p-4 hover:border-slate-700 transition-all flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <span className="text-xs font-bold text-slate-100 font-sans">
                      {threat.title}
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 whitespace-nowrap">
                      {Math.round(threat.similarity_score * 100)}% Sim
                    </span>
                  </div>

                  <div className="flex flex-wrap gap-2 mb-2 font-mono text-[10px]">
                    <span className="px-2 py-0.5 rounded bg-slate-900 text-cyan-300 border border-slate-800">
                      MITRE: {threat.mitre_id}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-900 text-purple-300 border border-slate-800">
                      {threat.tactic}
                    </span>
                    <span className={`px-2 py-0.5 rounded border ${
                      threat.severity === 'CRITICAL' ? 'bg-red-500/20 text-red-400 border-red-500/40' :
                      threat.severity === 'HIGH' ? 'bg-amber-500/20 text-amber-400 border-amber-500/40' :
                      threat.severity === 'SAFE' ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40' :
                      'bg-slate-800 text-slate-300 border-slate-700'
                    }`}>
                      {threat.severity}
                    </span>
                  </div>

                  <div className="text-[11px] text-slate-300 mb-2">
                    <strong className="text-slate-400">Match Reason: </strong>
                    {threat.match_justification}
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-900 text-[10px] text-slate-400 font-mono">
                  <strong className="text-emerald-400">Tactical Playbook: </strong>
                  {threat.recommended_playbook}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-4 bg-slate-900/60 rounded-xl border border-slate-800 text-center text-xs text-slate-400">
            No adversary campaign vectors matched. Email profile matches standard legitimate enterprise baseline.
          </div>
        )}
      </div>
    </div>
  );
};
