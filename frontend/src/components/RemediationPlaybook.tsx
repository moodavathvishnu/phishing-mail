import React from 'react';
import { ShieldCheck, CheckSquare, AlertOctagon, ArrowRight, Bell, ShieldX, Lock } from 'lucide-react';

interface RemediationPlaybookProps {
  verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING';
  playbook: string[];
}

export const RemediationPlaybook: React.FC<RemediationPlaybookProps> = ({ verdict, playbook }) => {
  const isPhishing = verdict === 'PHISHING';
  const isSuspicious = verdict === 'SUSPICIOUS';

  return (
    <div className="bg-[#0f172a] rounded-2xl border border-slate-800 p-5 shadow-xl">
      <div className="flex items-center space-x-2.5 mb-4">
        <div className={`p-2 rounded-xl border ${
          isPhishing ? 'bg-red-500/15 border-red-500/30 text-red-400' :
          isSuspicious ? 'bg-amber-500/15 border-amber-500/30 text-amber-400' :
          'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
        }`}>
          <Lock className="w-5 h-5" />
        </div>
        <div>
          <h3 className="text-base font-bold text-white">SOC Incident Response Playbook</h3>
          <p className="text-xs text-slate-400">
            Recommended remediation actions and containment procedures
          </p>
        </div>
      </div>

      <div className="space-y-2">
        {playbook && playbook.length > 0 ? (
          playbook.map((step, idx) => (
            <div
              key={idx}
              className="bg-slate-950/80 rounded-xl border border-slate-800/90 p-3 flex items-start space-x-3 text-xs"
            >
              <div className={`w-5 h-5 rounded-md flex items-center justify-center text-[10px] font-mono font-bold flex-shrink-0 mt-0.5 ${
                isPhishing ? 'bg-red-500/20 text-red-400 border border-red-500/40' :
                isSuspicious ? 'bg-amber-500/20 text-amber-400 border border-amber-500/40' :
                'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
              }`}>
                {idx + 1}
              </div>
              <div className="text-slate-200 font-medium leading-relaxed">
                {step}
              </div>
            </div>
          ))
        ) : (
          <p className="text-xs text-slate-400">No active response actions required.</p>
        )}
      </div>
    </div>
  );
};
