import React, { useState } from 'react';
import { BrainCircuit, ShieldAlert, ShieldCheck, AlertTriangle, ChevronDown, ChevronUp } from 'lucide-react';
export const AiExplanationBox = ({ explanation, category, executiveSummary, whatHappened, whyRisky, whatToDo, indicators = [], remediation = [], senderAnalysis, urlAnalysis = [] }) => {
    const [showTechnical, setShowTechnical] = useState(false);
    // 1. Dynamic "What it is" / whatHappened
    const getDynamicWhat = () => {
        if (whatHappened && whatHappened.trim().length > 5) {
            return whatHappened;
        }
        if (executiveSummary && executiveSummary.trim().length > 10) {
            return executiveSummary;
        }
        if (category === 'safe') {
            const senderDom = senderAnalysis?.envelope_domain || 'the sender domain';
            return `Verified authentic communication from ${senderDom}. The sender's cryptographic signatures and links have passed all security verification checks.`;
        }
        if (category === 'suspicious') {
            return `Suspicious communication detected with elevated risk markers. The email requires caution before clicking any links or taking action.`;
        }
        return `Dangerous email security threat detected. The email attempts deceptive social engineering, brand impersonation, or credential collection.`;
    };
    // 2. Dynamic "Why to care" / whyRisky
    const getDynamicWhy = () => {
        if (whyRisky && whyRisky.trim().length > 5) {
            return whyRisky;
        }
        const findings = [];
        // Auth findings
        if (senderAnalysis) {
            if (senderAnalysis.spf_status === 'PASS' && senderAnalysis.dkim_status === 'PASS') {
                findings.push(`SPF & DKIM signatures verified valid for ${senderAnalysis.envelope_domain || 'sender'}`);
            }
            else if (senderAnalysis.spf_status === 'FAIL' || senderAnalysis.dkim_status === 'FAIL') {
                findings.push(`Cryptographic domain verification failed (SPF: ${senderAnalysis.spf_status}, DKIM: ${senderAnalysis.dkim_status})`);
            }
            if (senderAnalysis.is_domain_mismatch) {
                findings.push(`Display name does not match the actual sender domain`);
            }
        }
        // URL findings
        const malUrls = urlAnalysis?.filter(u => u.risk_score >= 0.70 || (u.flags && u.flags.length > 0)) || [];
        if (malUrls.length > 0) {
            findings.push(`${malUrls.length} destination link(s) flagged with anomalous/deceptive attributes`);
        }
        else if (urlAnalysis && urlAnalysis.length > 0) {
            findings.push(`All ${urlAnalysis.length} embedded link(s) scanned clean`);
        }
        // Custom indicators from decision engine
        if (indicators && indicators.length > 0) {
            const activeIndicators = indicators.filter(i => !findings.some(f => f.toLowerCase().includes(i.toLowerCase()))).slice(0, 2);
            findings.push(...activeIndicators);
        }
        if (findings.length > 0) {
            return findings.join(' • ');
        }
        return category === 'safe'
            ? 'No deceptive links, fake brand targets, or credential traps detected.'
            : 'Anomalous communication attributes identified across multi-agent neural investigation.';
    };
    // 3. Dynamic "Next step" / whatToDo
    const getDynamicNextStep = () => {
        if (whatToDo && whatToDo.trim().length > 5) {
            return whatToDo;
        }
        if (remediation && remediation.length > 0 && remediation[0].trim().length > 5) {
            return remediation[0];
        }
        if (category === 'safe') {
            return 'You can safely read and interact with this email.';
        }
        if (category === 'suspicious') {
            return 'Verify with the sender through an official phone number or website before clicking any links.';
        }
        return 'Do NOT click any buttons, do NOT download attachments, and do NOT provide passwords or personal details.';
    };
    const badgeText = category === 'phishing'
        ? 'High-Risk Threat'
        : category === 'suspicious'
            ? 'Suspicious Caution'
            : 'Verified Safe';
    const theme = category === 'phishing'
        ? {
            border: 'border-red-200',
            bg: 'bg-red-50/30',
            badgeBg: 'bg-red-50 text-red-700 border-red-200',
            iconBg: 'bg-red-100 text-red-700',
        }
        : category === 'suspicious'
            ? {
                border: 'border-amber-200',
                bg: 'bg-amber-50/30',
                badgeBg: 'bg-amber-50 text-amber-800 border-amber-200',
                iconBg: 'bg-amber-100 text-amber-700',
            }
            : {
                border: 'border-emerald-200',
                bg: 'bg-emerald-50/30',
                badgeBg: 'bg-emerald-50 text-emerald-700 border-emerald-200',
                iconBg: 'bg-emerald-100 text-emerald-700',
            };
    const whatText = getDynamicWhat();
    const whyText = getDynamicWhy();
    const nextStepText = getDynamicNextStep();
    return (<div className={`rounded-2xl border ${theme.border} bg-white p-4 shadow-2xs space-y-3.5`}>
      
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded-xl bg-blue-50 text-blue-600 border border-blue-100">
            <BrainCircuit className="w-4 h-4"/>
          </div>
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-900 flex items-center gap-1.5">
              <span>Security Assessment</span>
            </h4>
            <p className="text-[10px] text-slate-500 font-medium">Automatic Mailbox Protection</p>
          </div>
        </div>

        <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${theme.badgeBg}`}>
          {badgeText}
        </span>
      </div>

      {/* Structured Guidance Cards */}
      <div className="space-y-2 text-xs">
        <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2.5">
          <div className="flex items-start gap-2">
            <div className="flex items-center gap-1.5 text-blue-700 font-bold shrink-0">
              <ShieldAlert className="w-3.5 h-3.5"/>
              <span>Assessment:</span>
            </div>
            <p className="text-slate-700 leading-relaxed font-normal">{whatText}</p>
          </div>
          
          <div className="flex items-start gap-2 pt-2 border-t border-slate-200/60">
            <div className="flex items-center gap-1.5 text-amber-700 font-bold shrink-0">
              <AlertTriangle className="w-3.5 h-3.5"/>
              <span>Risk Factors:</span>
            </div>
            <p className="text-slate-600 leading-relaxed font-normal">{whyText}</p>
          </div>

          <div className="flex items-start gap-2 pt-2 border-t border-slate-200/60">
            <div className="flex items-center gap-1.5 text-emerald-700 font-bold shrink-0">
              <ShieldCheck className="w-3.5 h-3.5"/>
              <span>Recommended:</span>
            </div>
            <p className="text-emerald-800 font-semibold leading-relaxed">{nextStepText}</p>
          </div>
        </div>
      </div>

      {/* Technical Forensic Breakdown (Toggleable) */}
      <div className="pt-1">
        <button onClick={() => setShowTechnical(!showTechnical)} className="w-full flex items-center justify-between text-[11px] font-semibold text-slate-600 hover:text-slate-900 py-2 px-3 rounded-xl bg-slate-50 hover:bg-slate-100 transition border border-slate-200 cursor-pointer">
          <span className="flex items-center gap-1.5">
            <BrainCircuit className="w-3.5 h-3.5 text-slate-500"/>
            <span>{showTechnical ? 'Hide Technical Details' : 'View Full Technical Breakdown'}</span>
          </span>
          {showTechnical ? <ChevronUp className="w-3.5 h-3.5"/> : <ChevronDown className="w-3.5 h-3.5"/>}
        </button>

        {showTechnical && (<div className="mt-2.5 p-3 rounded-xl bg-slate-900 text-slate-200 border border-slate-800 text-[11px] leading-relaxed font-mono whitespace-pre-line animate-in fade-in duration-200">
            {explanation || whatText}
          </div>)}
      </div>

      {/* Footer Info */}
      <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[10px] text-slate-500 font-medium">
        <span className="flex items-center gap-1 text-slate-600">
          <BrainCircuit className="w-3 h-3 text-blue-600"/>
          Neural Safety Engine
        </span>
        <span className="text-slate-500">
          Domain & Link Verified
        </span>
      </div>

    </div>);
};
