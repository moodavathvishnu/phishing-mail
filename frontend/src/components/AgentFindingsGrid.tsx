import React, { useState } from 'react';
import { Brain, Globe, ShieldCheck, ShieldAlert, CheckCircle2, XCircle, AlertTriangle, ExternalLink, Link2, Key, HelpCircle } from 'lucide-react';
import { ContentRiskOutput, URLRiskOutput, AuthRiskOutput } from '../types/agentic';

interface AgentFindingsGridProps {
  contentRisk: ContentRiskOutput;
  urlRisk: URLRiskOutput;
  authRisk: AuthRiskOutput;
}

export const AgentFindingsGrid: React.FC<AgentFindingsGridProps> = ({
  contentRisk,
  urlRisk,
  authRisk
}) => {
  const [activeSubTab, setActiveSubTab] = useState<'all' | 'content' | 'urls' | 'headers'>('all');

  const getRiskBadge = (level: string) => {
    switch (level) {
      case 'CRITICAL':
        return 'bg-red-500/20 text-red-400 border-red-500/40';
      case 'HIGH':
        return 'bg-orange-500/20 text-orange-400 border-orange-500/40';
      case 'MEDIUM':
        return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
      default:
        return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
    }
  };

  return (
    <div className="space-y-4">
      {/* Section Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-white flex items-center space-x-2">
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
            <span>Parallel Tri-Agent Forensic Audit</span>
          </h3>
          <p className="text-xs text-slate-400">
            Independent evaluation by LLM Content, URL Forensics, and RFC Header Authentication Agents
          </p>
        </div>

        {/* View Filter */}
        <div className="flex bg-slate-900 p-1 rounded-lg border border-slate-800 self-start">
          {(['all', 'content', 'urls', 'headers'] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => setActiveSubTab(tab)}
              className={`px-3 py-1 rounded text-xs font-semibold uppercase tracking-wider transition-all ${
                activeSubTab === tab
                  ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab === 'all' ? 'All (3X)' : tab}
            </button>
          ))}
        </div>
      </div>

      {/* 3-Column Agent Cards Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        
        {/* ========================================================================= */}
        {/* 1. LLM CONTENT AGENT CARD */}
        {/* ========================================================================= */}
        {(activeSubTab === 'all' || activeSubTab === 'content') && (
          <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl flex flex-col justify-between">
            <div>
              {/* Top Header */}
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center space-x-2.5">
                  <div className="p-2 rounded-xl bg-purple-500/15 border border-purple-500/30 text-purple-400">
                    <Brain className="w-5 h-5" />
                  </div>
                  <div>
                    <h4 className="text-sm font-bold text-white">LLM Content Agent</h4>
                    <span className="text-[10px] font-mono text-purple-400">Semantic & Pretexting</span>
                  </div>
                </div>
                <span className={`text-xs font-bold font-mono px-2.5 py-0.5 rounded-full border ${getRiskBadge(contentRisk.risk_level)}`}>
                  {contentRisk.risk_level} ({Math.round(contentRisk.risk_score * 100)}%)
                </span>
              </div>

              {/* Inferred Intent */}
              <div className="bg-slate-900/90 rounded-xl p-3 border border-slate-800 mb-3">
                <div className="text-[10px] font-mono uppercase text-slate-400 tracking-wider mb-1">
                  Inferred Intent
                </div>
                <div className="text-xs font-bold text-slate-100">
                  {contentRisk.intent}
                </div>
                {contentRisk.impersonated_entity && (
                  <div className="mt-1 text-[11px] text-amber-400 flex items-center space-x-1">
                    <span>Impersonated Target:</span>
                    <strong className="underline">{contentRisk.impersonated_entity}</strong>
                  </div>
                )}
              </div>

              {/* Psychological Triggers */}
              {contentRisk.psychological_triggers && contentRisk.psychological_triggers.length > 0 && (
                <div className="mb-3">
                  <div className="text-[10px] font-mono uppercase text-slate-400 tracking-wider mb-1.5">
                    Psychological Triggers
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {contentRisk.psychological_triggers.map((trig, i) => (
                      <span key={i} className="text-[11px] px-2 py-0.5 rounded bg-purple-950/40 text-purple-300 border border-purple-500/30 font-medium">
                        {trig}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Detected Tactics */}
              {contentRisk.detected_tactics && contentRisk.detected_tactics.length > 0 && (
                <div className="mb-3">
                  <div className="text-[10px] font-mono uppercase text-slate-400 tracking-wider mb-1.5">
                    Social Engineering Tactics
                  </div>
                  <ul className="text-xs space-y-1 text-slate-300">
                    {contentRisk.detected_tactics.map((tac, i) => (
                      <li key={i} className="flex items-start space-x-1.5">
                        <span className="text-purple-400 font-bold">•</span>
                        <span>{tac}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Suspicious Quotes */}
              {contentRisk.suspicious_quotes && contentRisk.suspicious_quotes.length > 0 && (
                <div className="mb-3">
                  <div className="text-[10px] font-mono uppercase text-slate-400 tracking-wider mb-1.5">
                    Flagged Quotations
                  </div>
                  <div className="space-y-1">
                    {contentRisk.suspicious_quotes.map((q, i) => (
                      <div key={i} className="text-[11px] font-mono italic bg-slate-950/80 p-2 rounded border border-slate-800 text-amber-300">
                        "{q}"
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Reasoning Summary */}
            <div className="pt-3 border-t border-slate-800 text-xs text-slate-400">
              {contentRisk.reasoning_summary}
            </div>
          </div>
        )}

        {/* ========================================================================= */}
        {/* 2. URL ANALYSIS AGENT CARD */}
        {/* ========================================================================= */}
        {(activeSubTab === 'all' || activeSubTab === 'urls') && (
          <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl flex flex-col justify-between">
            <div>
              {/* Top Header */}
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center space-x-2.5">
                  <div className="p-2 rounded-xl bg-sky-500/15 border border-sky-500/30 text-sky-400">
                    <Globe className="w-5 h-5" />
                  </div>
                  <div>
                    <h4 className="text-sm font-bold text-white">URL Analysis Agent</h4>
                    <span className="text-[10px] font-mono text-sky-400">Domain & Homoglyphs</span>
                  </div>
                </div>
                <span className={`text-xs font-bold font-mono px-2.5 py-0.5 rounded-full border ${getRiskBadge(urlRisk.risk_level)}`}>
                  {urlRisk.risk_level} ({Math.round(urlRisk.url_risk_score * 100)}%)
                </span>
              </div>

              {/* Scanned Links Summary */}
              <div className="bg-slate-900/90 rounded-xl p-3 border border-slate-800 mb-3">
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-400">Total URLs Scanned:</span>
                  <strong className="font-mono text-white">{urlRisk.url_count}</strong>
                </div>
                <div className="flex justify-between items-center text-xs mt-1">
                  <span className="text-slate-400">Malicious Links:</span>
                  <strong className={`font-mono ${urlRisk.malicious_urls.length > 0 ? 'text-red-400 font-bold' : 'text-slate-400'}`}>
                    {urlRisk.malicious_urls.length}
                  </strong>
                </div>
              </div>

              {/* Detected Techniques */}
              {urlRisk.detected_techniques && urlRisk.detected_techniques.length > 0 && (
                <div className="mb-3">
                  <div className="text-[10px] font-mono uppercase text-slate-400 tracking-wider mb-1.5">
                    URL Attack Techniques
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {urlRisk.detected_techniques.map((tech, i) => (
                      <span key={i} className="text-[11px] px-2 py-0.5 rounded bg-sky-950/40 text-sky-300 border border-sky-500/30 font-medium">
                        {tech}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Forensics Breakdown List */}
              <div className="space-y-2 mb-3 max-h-48 overflow-y-auto pr-1">
                {urlRisk.url_forensic_breakdown && urlRisk.url_forensic_breakdown.length > 0 ? (
                  urlRisk.url_forensic_breakdown.map((u, i) => (
                    <div key={i} className="bg-slate-950/80 p-2.5 rounded-xl border border-slate-800 text-xs">
                      <div className="flex items-center justify-between font-mono text-[11px] mb-1">
                        <span className="text-cyan-300 font-bold truncate max-w-[180px]">{u.domain}</span>
                        <span className={`px-1.5 py-0.2 rounded text-[10px] ${getRiskBadge(u.risk_level)}`}>
                          {u.risk_score * 100}%
                        </span>
                      </div>
                      <div className="text-[10px] font-mono text-slate-400 truncate mb-1.5" title={u.url}>
                        {u.url}
                      </div>
                      {u.flags.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {u.flags.map((f, j) => (
                            <span key={j} className="text-[9px] px-1.5 py-0.5 rounded bg-red-950/50 text-red-300 border border-red-500/20">
                              {f}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))
                ) : (
                  <div className="text-xs text-slate-400 italic p-3 text-center">
                    No external hyperlinks detected.
                  </div>
                )}
              </div>
            </div>

            {/* Reasoning Summary */}
            <div className="pt-3 border-t border-slate-800 text-xs text-slate-400">
              {urlRisk.reasoning_summary}
            </div>
          </div>
        )}

        {/* ========================================================================= */}
        {/* 3. HEADER ANALYSIS AGENT CARD */}
        {/* ========================================================================= */}
        {(activeSubTab === 'all' || activeSubTab === 'headers') && (
          <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl flex flex-col justify-between">
            <div>
              {/* Top Header */}
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center space-x-2.5">
                  <div className="p-2 rounded-xl bg-amber-500/15 border border-amber-500/30 text-amber-400">
                    <ShieldAlert className="w-5 h-5" />
                  </div>
                  <div>
                    <h4 className="text-sm font-bold text-white">Header Analysis Agent</h4>
                    <span className="text-[10px] font-mono text-amber-400">SPF / DKIM / DMARC</span>
                  </div>
                </div>
                <span className={`text-xs font-bold font-mono px-2.5 py-0.5 rounded-full border ${getRiskBadge(authRisk.risk_level)}`}>
                  {authRisk.risk_level} ({Math.round(authRisk.auth_risk_score * 100)}%)
                </span>
              </div>

              {/* Authentication Status Pills */}
              <div className="grid grid-cols-3 gap-2 mb-3">
                
                {/* SPF */}
                <div className="bg-slate-900/90 p-2 rounded-xl border border-slate-800 text-center">
                  <div className="text-[10px] font-mono text-slate-400 uppercase">SPF</div>
                  <div className={`text-xs font-black font-mono mt-0.5 ${
                    authRisk.spf_status === 'PASS' ? 'text-emerald-400' :
                    authRisk.spf_status === 'FAIL' ? 'text-red-400' : 'text-amber-400'
                  }`}>
                    {authRisk.spf_status}
                  </div>
                </div>

                {/* DKIM */}
                <div className="bg-slate-900/90 p-2 rounded-xl border border-slate-800 text-center">
                  <div className="text-[10px] font-mono text-slate-400 uppercase">DKIM</div>
                  <div className={`text-xs font-black font-mono mt-0.5 ${
                    authRisk.dkim_status === 'PASS' ? 'text-emerald-400' :
                    authRisk.dkim_status === 'FAIL' ? 'text-red-400' : 'text-amber-400'
                  }`}>
                    {authRisk.dkim_status}
                  </div>
                </div>

                {/* DMARC */}
                <div className="bg-slate-900/90 p-2 rounded-xl border border-slate-800 text-center">
                  <div className="text-[10px] font-mono text-slate-400 uppercase">DMARC</div>
                  <div className={`text-xs font-black font-mono mt-0.5 ${
                    authRisk.dmarc_status === 'PASS' ? 'text-emerald-400' :
                    authRisk.dmarc_status === 'FAIL' ? 'text-red-400' : 'text-amber-400'
                  }`}>
                    {authRisk.dmarc_status}
                  </div>
                </div>

              </div>

              {/* Alignment & Spoofing Flags */}
              <div className="bg-slate-900/90 rounded-xl p-3 border border-slate-800 mb-3 space-y-1.5 text-xs">
                <div className="flex justify-between items-center">
                  <span className="text-slate-400">Domain Alignment:</span>
                  <span className={`font-mono font-bold ${authRisk.alignment_status === 'ALIGNED' ? 'text-emerald-400' : 'text-amber-400'}`}>
                    {authRisk.alignment_status}
                  </span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-slate-400">Display Name Spoofed:</span>
                  <span className={`font-mono font-bold ${authRisk.display_name_spoofed ? 'text-red-400' : 'text-emerald-400'}`}>
                    {authRisk.display_name_spoofed ? 'YES (FLAGGED)' : 'NO'}
                  </span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-slate-400">Reply-To Divergence:</span>
                  <span className={`font-mono font-bold ${authRisk.reply_to_mismatch ? 'text-amber-400' : 'text-slate-400'}`}>
                    {authRisk.reply_to_mismatch ? 'YES' : 'NO'}
                  </span>
                </div>
              </div>

              {/* Header Anomalies List */}
              {authRisk.auth_anomalies && authRisk.auth_anomalies.length > 0 && (
                <div className="mb-3">
                  <div className="text-[10px] font-mono uppercase text-slate-400 tracking-wider mb-1.5">
                    Authentication Anomalies
                  </div>
                  <ul className="text-xs space-y-1 text-slate-300">
                    {authRisk.auth_anomalies.map((anom, i) => (
                      <li key={i} className="flex items-start space-x-1.5 text-amber-200">
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400 flex-shrink-0 mt-0.5" />
                        <span>{anom}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Reasoning Summary */}
            <div className="pt-3 border-t border-slate-800 text-xs text-slate-400">
              {authRisk.reasoning_summary}
            </div>
          </div>
        )}

      </div>
    </div>
  );
};
