import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  CheckSquare,
  AlertTriangle,
  Award,
  Zap,
  Lock,
  Scissors,
  Ban,
  CheckCircle2,
  FileCheck
} from 'lucide-react';
import {
  Stage9EvidenceCorrelation,
  Stage10DecisionEngine
} from '../../types/agentic';
import { api } from '../../services/api';

interface Props {
  emailId?: string;
  correlationData?: Stage9EvidenceCorrelation;
  decisionData?: Stage10DecisionEngine;
  onActionTriggered?: () => void;
}

export const EvidenceCorrelationCard: React.FC<Props> = ({
  emailId,
  correlationData,
  decisionData,
  onActionTriggered
}) => {
  const [actionStatus, setActionStatus] = useState<string | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);

  const handleQuarantine = async () => {
    if (!emailId) return;
    setIsExecuting(true);
    try {
      await api.quarantineEmail(emailId);
      setActionStatus('Message successfully quarantined and isolated from inbox.');
      if (onActionTriggered) onActionTriggered();
    } catch (e) {
      setActionStatus('Failed to quarantine message.');
    } finally {
      setIsExecuting(false);
    }
  };

  const handleBlockSender = async () => {
    if (!emailId) return;
    setIsExecuting(true);
    try {
      await api.blockSender(emailId);
      setActionStatus('Sender email address added to blocklist.');
      if (onActionTriggered) onActionTriggered();
    } catch (e) {
      setActionStatus('Failed to block sender.');
    } finally {
      setIsExecuting(false);
    }
  };

  const handleDefang = async () => {
    if (!emailId) return;
    setIsExecuting(true);
    try {
      await api.defangUrls(emailId);
      setActionStatus('All embedded hyperlinks neutralized to prevent execution.');
      if (onActionTriggered) onActionTriggered();
    } catch (e) {
      setActionStatus('Failed to defang URLs.');
    } finally {
      setIsExecuting(false);
    }
  };

  const handleExecuteAllPlaybook = async () => {
    if (!emailId) return;
    setIsExecuting(true);
    try {
      await api.executeAllPlaybook(emailId);
      setActionStatus('Full automated shield applied (Quarantine + Block + Neutralize).');
      if (onActionTriggered) onActionTriggered();
    } catch (e) {
      setActionStatus('Failed to execute containment playbook.');
    } finally {
      setIsExecuting(false);
    }
  };

  const corroborations = correlationData?.corroborating_evidence || [];
  const playbook = decisionData?.remediation_playbook || [
    'Quarantine email from mailbox view.',
    'Block sender domain on safety firewall.',
    'Neutralize embedded hyperlinks.'
  ];

  return (
    <div className="space-y-4 select-none">
      {/* Overview Callout */}
      <div className="p-4 rounded-2xl bg-blue-50/50 border border-blue-100 text-xs flex items-start gap-3">
        <div className="p-2 rounded-xl bg-blue-600 text-white shrink-0 shadow-xs">
          <Zap className="w-4 h-4" />
        </div>
        <div className="space-y-0.5">
          <span className="text-blue-900 font-bold uppercase tracking-wider text-[11px] block">
            Safety Engine & Action Center
          </span>
          <p className="text-slate-600 leading-relaxed text-[11.5px]">
            The safety engine cross-checks sender identity, link destinations, and message text to detect impersonation and provides 1-click protection actions.
          </p>
        </div>
      </div>

      {/* 1. Cross-Check Findings */}
      <div className="bg-white rounded-2xl border border-slate-200/90 p-4 shadow-2xs space-y-3">
        <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
          <div className="flex items-center space-x-2.5">
            <div className="p-1.5 rounded-xl bg-slate-100 text-slate-700">
              <ShieldAlert className="w-4 h-4 text-slate-700" />
            </div>
            <div>
              <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                Evidence Findings
              </h4>
              <p className="text-[10.5px] text-slate-500 font-medium">
                Multi-factor risk indicators and pattern check
              </p>
            </div>
          </div>
          {correlationData && (
            <span className="text-xs font-mono font-bold px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-800 border border-slate-200">
              Score: {correlationData.fused_correlation_score}/100
            </span>
          )}
        </div>

        {/* Corroborating Findings */}
        <div className="space-y-2">
          <span className="text-[11px] font-semibold text-slate-700">Verified Risk Factors:</span>
          {corroborations.length > 0 ? (
            corroborations.map((item, idx) => (
              <div
                key={idx}
                className="bg-slate-50/80 p-3 rounded-xl border border-slate-200/80 text-xs space-y-1.5"
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-slate-900">{item.indicator_title}</span>
                  <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
                    Confidence: {Math.round(item.confidence_weight * 100)}%
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5 pt-0.5">
                  {item.confirming_sources.map((src, sIdx) => (
                    <span
                      key={sIdx}
                      className="text-[10px] font-mono px-2 py-0.5 rounded-md bg-white text-slate-700 border border-slate-200"
                    >
                      ✓ {src}
                    </span>
                  ))}
                </div>
              </div>
            ))
          ) : (
            <div className="text-xs text-slate-500 p-2.5 bg-slate-50 rounded-xl border border-slate-200/60">
              All safety indicators verified within normal bounds.
            </div>
          )}
        </div>
      </div>

      {/* 2. Interactive Actions Console */}
      <div className="bg-white rounded-2xl border border-slate-200/90 p-4 shadow-2xs space-y-3">
        <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
          <div className="flex items-center space-x-2.5">
            <div className="p-1.5 rounded-xl bg-blue-50 text-blue-600">
              <Award className="w-4 h-4" />
            </div>
            <div>
              <h4 className="text-xs font-bold text-slate-900 uppercase tracking-wider">
                1-Click Safety Actions
              </h4>
              <p className="text-[10.5px] text-slate-500 font-medium">
                Instant protection controls for this email
              </p>
            </div>
          </div>
          {decisionData && (
            <span className={`text-xs font-mono font-bold px-2.5 py-0.5 rounded-full border ${
              decisionData.verdict === 'PHISHING'
                ? 'bg-red-50 text-red-700 border-red-200'
                : decisionData.verdict === 'SUSPICIOUS'
                ? 'bg-amber-50 text-amber-800 border-amber-200'
                : 'bg-emerald-50 text-emerald-700 border-emerald-200'
            }`}>
              VERDICT: {decisionData.verdict}
            </span>
          )}
        </div>

        {/* Action Status Feedback */}
        {actionStatus && (
          <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-medium flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" />
            <span>{actionStatus}</span>
          </div>
        )}

        {/* Interactive Action Buttons */}
        {emailId && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-1">
            <button
              onClick={handleQuarantine}
              disabled={isExecuting}
              title="Isolates the email from your inbox so no one can accidentally click it"
              className="flex flex-col items-start p-3 rounded-xl bg-red-50 hover:bg-red-100/80 text-red-800 border border-red-200 text-xs font-bold transition cursor-pointer disabled:opacity-50 space-y-0.5 active:scale-98"
            >
              <div className="flex items-center gap-1.5 text-red-700">
                <Lock className="w-4 h-4 text-red-600" />
                <span className="text-xs font-extrabold">Quarantine Email</span>
              </div>
              <span className="text-[10.5px] text-slate-500 font-normal">Move to isolated safe vault</span>
            </button>

            <button
              onClick={handleBlockSender}
              disabled={isExecuting}
              title="Adds sender address to blocklist so they cannot email you again"
              className="flex flex-col items-start p-3 rounded-xl bg-amber-50 hover:bg-amber-100/80 text-amber-900 border border-amber-200 text-xs font-bold transition cursor-pointer disabled:opacity-50 space-y-0.5 active:scale-98"
            >
              <div className="flex items-center gap-1.5 text-amber-800">
                <Ban className="w-4 h-4 text-amber-600" />
                <span className="text-xs font-extrabold">Block Sender</span>
              </div>
              <span className="text-[10.5px] text-slate-500 font-normal">Stop future emails from sender</span>
            </button>

            <button
              onClick={handleDefang}
              disabled={isExecuting}
              title="Disarms all links in the email so clicking them does not open harmful websites"
              className="flex flex-col items-start p-3 rounded-xl bg-purple-50 hover:bg-purple-100/80 text-purple-900 border border-purple-200 text-xs font-bold transition cursor-pointer disabled:opacity-50 space-y-0.5 active:scale-98"
            >
              <div className="flex items-center gap-1.5 text-purple-800">
                <Scissors className="w-4 h-4 text-purple-600" />
                <span className="text-xs font-extrabold">Neutralize Links</span>
              </div>
              <span className="text-[10.5px] text-slate-500 font-normal">Disarm dangerous clickable URLs</span>
            </button>

            <button
              onClick={handleExecuteAllPlaybook}
              disabled={isExecuting}
              title="Executes all safety protections at once: Quarantine, Block, and Neutralize"
              className="flex flex-col items-start p-3 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold transition cursor-pointer disabled:opacity-50 space-y-0.5 active:scale-98 shadow-xs"
            >
              <div className="flex items-center gap-1.5 text-cyan-300">
                <Zap className="w-4 h-4 text-cyan-300" />
                <span className="text-xs font-extrabold text-white">1-Click Full Shield</span>
              </div>
              <span className="text-[10.5px] text-slate-300 font-normal">Quarantine + Block + Neutralize</span>
            </button>
          </div>
        )}

        {/* Recommended Mitigation Playbook */}
        <div className="space-y-1.5 pt-2">
          <span className="text-[11px] font-semibold text-slate-700">Recommended Next Steps:</span>
          {playbook.map((step, idx) => (
            <div
              key={idx}
              className="p-2.5 bg-slate-50/80 rounded-xl border border-slate-200/80 flex items-start gap-2.5 text-xs text-slate-700"
            >
              <span className="w-4 h-4 rounded-full bg-blue-100 text-blue-700 font-mono font-bold text-[10px] flex items-center justify-center shrink-0 mt-0.5 border border-blue-200">
                {idx + 1}
              </span>
              <span className="leading-snug">{step}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
