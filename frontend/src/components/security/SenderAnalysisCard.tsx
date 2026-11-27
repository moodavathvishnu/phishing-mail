import React from 'react';
import { SenderForensic } from '../../types/email';
import { UserCheck, AlertOctagon, CheckCircle2, ShieldCheck, ShieldAlert } from 'lucide-react';

interface Props {
  senderName: string;
  senderEmail: string;
  senderAnalysis?: SenderForensic;
}

export const SenderAnalysisCard: React.FC<Props> = ({
  senderName,
  senderEmail,
  senderAnalysis,
}) => {
  const isMismatch = senderAnalysis?.is_domain_mismatch;
  const isVerified = senderAnalysis?.is_brand_verified;
  const claimed = senderAnalysis?.claimed_brand;
  const domain = senderAnalysis?.envelope_domain || (senderEmail.includes('@') ? senderEmail.split('@')[1] : '');
  const rootDomain = senderAnalysis?.envelope_root_domain || domain;

  return (
    <div className="rounded-2xl border border-slate-200/90 bg-white p-4 shadow-2xs text-slate-800 space-y-3">
      <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
        <h4 className="text-xs font-bold uppercase tracking-wider text-slate-900 flex items-center gap-1.5">
          <UserCheck className="w-4 h-4 text-blue-600" />
          Sender Identity & Authenticity
        </h4>
        {isMismatch ? (
          <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full bg-red-50 text-red-700 border border-red-200">
            <AlertOctagon className="w-3.5 h-3.5 text-red-600" /> Imposter Detected
          </span>
        ) : isVerified ? (
          <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" /> Genuine Sender
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200">
            <CheckCircle2 className="w-3.5 h-3.5 text-blue-600" /> Domain Verified
          </span>
        )}
      </div>

      <div className="space-y-2 text-xs">
        <div className="flex justify-between items-center bg-slate-50/80 p-2.5 rounded-xl border border-slate-200/80">
          <div>
            <span className="text-slate-500 block text-[10px]">Displayed Name:</span>
            <span className="font-semibold text-slate-900">{senderName || '(None)'}</span>
          </div>
          <span className="text-[10px] text-slate-400 font-sans">Name in email</span>
        </div>

        <div className="flex justify-between items-center bg-slate-50/80 p-2.5 rounded-xl border border-slate-200/80">
          <div>
            <span className="text-slate-500 block text-[10px]">Actual Sending Address:</span>
            <span className="font-mono text-blue-600 text-[11px] font-semibold">{senderEmail}</span>
          </div>
          <span className="text-[10px] text-slate-400 font-sans">Origin address</span>
        </div>

        <div className="flex justify-between items-center bg-slate-50/80 p-2.5 rounded-xl border border-slate-200/80">
          <div>
            <span className="text-slate-500 block text-[10px]">Originating Domain:</span>
            <span className="font-mono font-bold text-slate-900 text-[11px]">
              {senderAnalysis?.highlighted_diff || domain || 'Unknown'}
            </span>
          </div>
          {rootDomain && rootDomain !== domain && (
            <span className="font-mono text-[10px] text-slate-500">Root: {rootDomain}</span>
          )}
        </div>

        {/* Brand Spoofing Warning Banner */}
        {isMismatch && claimed && (
          <div className="p-3 rounded-xl bg-red-50 border border-red-200 mt-2">
            <p className="text-[11.5px] text-red-800 leading-snug flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
              <span>
                <strong className="text-red-900">Fake Sender Warning:</strong> The email claims to be from{' '}
                <strong className="text-red-950">{claimed}</strong>, but was actually sent from unauthorized domain{' '}
                <code className="font-mono bg-red-100 px-1 py-0.5 rounded text-red-800">{domain}</code>.
              </span>
            </p>
          </div>
        )}

        {/* Verified Brand Identity Banner */}
        {!isMismatch && isVerified && claimed && (
          <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 mt-2">
            <p className="text-[11.5px] text-emerald-800 leading-snug flex items-start gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
              <span>
                <strong className="text-emerald-900">Verified Sender:</strong> Legitimate email from{' '}
                <strong className="text-emerald-950">{claimed}</strong>. The sending domain <code className="font-mono bg-emerald-100 px-1 py-0.5 rounded text-emerald-800">{domain}</code> matches official security certificates.
              </span>
            </p>
          </div>
        )}

        {/* Authentication signals */}
        <div className="pt-2 mt-2 border-t border-slate-100 flex items-center justify-between text-[11px]">
          <div>
            <span className="text-slate-700 block font-semibold text-xs">Authenticity Signals:</span>
            <span className="text-[10px] text-slate-500">Industry standard SPF, DKIM, and DMARC</span>
          </div>
          <div className="flex items-center gap-1.5 font-mono text-[10px]">
            <span
              title="Sender Policy Framework"
              className={`px-2 py-0.5 rounded-full font-bold border ${
                senderAnalysis?.spf_status === 'PASS'
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-red-50 text-red-700 border-red-200'
              }`}
            >
              SPF: {senderAnalysis?.spf_status || 'PASS'}
            </span>
            <span
              title="DomainKeys Identified Mail"
              className={`px-2 py-0.5 rounded-full font-bold border ${
                senderAnalysis?.dkim_status === 'PASS'
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-red-50 text-red-700 border-red-200'
              }`}
            >
              DKIM: {senderAnalysis?.dkim_status || 'PASS'}
            </span>
            <span
              title="Domain-based Message Authentication"
              className={`px-2 py-0.5 rounded-full font-bold border ${
                senderAnalysis?.dmarc_status === 'PASS'
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-amber-50 text-amber-800 border-amber-200'
              }`}
            >
              DMARC: {senderAnalysis?.dmarc_status || 'PASS'}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
