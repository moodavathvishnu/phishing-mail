import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert, Sparkles, CheckCircle2, ChevronRight } from 'lucide-react';
import { FinalDecisionOutput } from '../types/agentic';

interface VerdictBannerProps {
  decision: FinalDecisionOutput;
}

export const VerdictBanner: React.FC<VerdictBannerProps> = ({ decision }) => {
  const isPhishing = decision.verdict === 'PHISHING';
  const isSuspicious = decision.verdict === 'SUSPICIOUS';
  const isSafe = decision.verdict === 'SAFE';

  const theme = isPhishing
    ? {
        border: 'border-red-500/60',
        bg: 'bg-gradient-to-br from-red-950/60 via-slate-900 to-slate-900',
        badgeBg: 'bg-red-500/20 text-red-400 border-red-500/40',
        icon: <ShieldAlert className="w-8 h-8 text-red-400 animate-pulse" />,
        barColor: 'bg-gradient-to-r from-orange-500 to-red-500',
        title: 'PHISHING ATTACK DETECTED',
        tagline: 'High-severity adversary threat attempting credential harvesting, financial fraud, or malware delivery.'
      }
    : isSuspicious
    ? {
        border: 'border-amber-500/60',
        bg: 'bg-gradient-to-br from-amber-950/60 via-slate-900 to-slate-900',
        badgeBg: 'bg-amber-500/20 text-amber-400 border-amber-500/40',
        icon: <AlertTriangle className="w-8 h-8 text-amber-400 animate-pulse" />,
        barColor: 'bg-gradient-to-r from-yellow-500 to-amber-500',
        title: 'SUSPICIOUS COMMUNICATION DETECTED',
        tagline: 'Unverified external sender or deceptive urgency patterns detected. Exercise caution.'
      }
    : {
        border: 'border-emerald-500/60',
        bg: 'bg-gradient-to-br from-emerald-950/60 via-slate-900 to-slate-900',
        badgeBg: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40',
        icon: <ShieldCheck className="w-8 h-8 text-emerald-400" />,
        barColor: 'bg-gradient-to-r from-teal-500 to-emerald-500',
        title: 'VERIFIED LEGITIMATE EMAIL',
        tagline: 'Email passed all multi-agent verification checks with authentic cryptographic signatures.'
      };

  return (
    <div className={`rounded-3xl border ${theme.border} ${theme.bg} p-6 sm:p-7 shadow-2xl relative overflow-hidden backdrop-blur-md`}>
      <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6">
        
        {/* Left: Verdict Badge & Executive Summary */}
        <div className="flex items-start space-x-4 max-w-2xl">
          <div className="p-3.5 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-inner flex-shrink-0">
            {theme.icon}
          </div>
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`px-3 py-1 rounded-full text-xs font-black uppercase tracking-wider border ${theme.badgeBg}`}>
                FINAL VERDICT: {decision.verdict}
              </span>
              <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-slate-800/90 text-slate-300 border border-slate-700">
                {decision.threat_category}
              </span>
              {decision.rule_overrides_applied && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-purple-500/20 text-purple-300 border border-purple-500/40">
                  RULE GATEKEEPER OVERRIDE
                </span>
              )}
            </div>
            
            <h2 className="text-xl sm:text-2xl font-black text-white tracking-tight">
              {theme.title}
            </h2>
            
            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed font-medium">
              {decision.executive_summary || theme.tagline}
            </p>

            {/* Plain English "What This Means For You" Callout */}
            <div className="mt-2.5 p-3 rounded-2xl bg-slate-950/70 border border-slate-800/80 text-xs space-y-1">
              <span className="text-cyan-400 font-bold uppercase tracking-wider text-[10px] flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Actionable Security Assessment:</span>
              </span>
              <p className="text-slate-200 leading-relaxed">
                {isPhishing
                  ? "This message is a confirmed threat. The sender is attempting credential harvesting or unauthorized payload delivery. Do not click links or provide credentials."
                  : isSuspicious
                  ? "This message exhibits elevated risk factors from an unverified external source. Exercise caution before clicking links or executing instructions."
                  : "This email is authentic and verified. Cryptographic signatures (SPF/DKIM/DMARC) passed all security checks."}
              </p>
            </div>
          </div>
        </div>

        {/* Right: Risk & Confidence Meters */}
        <div className="flex items-center space-x-6 bg-slate-950/80 p-5 rounded-2xl border border-slate-800/90 w-full lg:w-auto justify-around shadow-inner">
          
          {/* Risk Score */}
          <div className="text-center min-w-[105px]">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1 font-bold">
              Overall Risk
            </div>
            <div className="text-3xl sm:text-4xl font-black font-mono tracking-tight text-white flex items-baseline justify-center">
              <span>{decision.risk_score}</span>
              <span className="text-xs text-slate-500 font-normal ml-0.5">/100</span>
            </div>
            <div className="w-24 h-2 bg-slate-800 rounded-full mt-2 mx-auto overflow-hidden">
              <div
                className={`h-full rounded-full ${theme.barColor}`}
                style={{ width: `${Math.min(100, Math.max(5, decision.risk_score))}%` }}
              ></div>
            </div>
          </div>

          <div className="h-12 w-px bg-slate-800"></div>

          {/* Confidence Score */}
          <div className="text-center min-w-[105px]">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1 font-bold">
              Confidence
            </div>
            <div className="text-3xl sm:text-4xl font-black font-mono tracking-tight text-cyan-400 flex items-baseline justify-center">
              <span>{decision.confidence_score}</span>
              <span className="text-xs text-cyan-600 font-normal ml-0.5">%</span>
            </div>
            <div className="w-24 h-2 bg-slate-800 rounded-full mt-2 mx-auto overflow-hidden">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500"
                style={{ width: `${Math.min(100, Math.max(5, decision.confidence_score))}%` }}
              ></div>
            </div>
          </div>

        </div>

      </div>

      {/* Threat Indicators Pills */}
      {decision.key_threat_indicators && decision.key_threat_indicators.length > 0 && (
        <div className="mt-4 pt-4 border-t border-slate-800/80 flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-mono uppercase text-slate-400 tracking-wider mr-1 flex items-center space-x-1 font-bold">
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
            <span>Key Forensic Flags:</span>
          </span>
          {decision.key_threat_indicators.map((ind, idx) => (
            <span
              key={idx}
              className="text-xs px-3 py-1 rounded-xl bg-slate-900/90 text-slate-200 border border-slate-700/80 font-mono shadow-xs"
            >
              • {ind}
            </span>
          ))}
        </div>
      )}
    </div>
  );
};
