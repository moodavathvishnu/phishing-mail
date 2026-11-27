import React from 'react';
import { FileText, ShieldAlert, CheckCircle2, AlertTriangle, Scale, Lock } from 'lucide-react';

export const TermsConditionsView: React.FC = () => {
  return (
    <div className="h-full overflow-y-auto max-w-5xl mx-auto px-4 sm:px-6 py-6 space-y-6 text-slate-700 pr-2">
      {/* Header */}
      <div className="bg-white rounded-3xl border border-slate-200/90 p-6 sm:p-8 shadow-2xs space-y-3">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 rounded-2xl bg-indigo-50 text-indigo-600 border border-indigo-200/80">
            <Scale className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-extrabold text-slate-950 tracking-tight">Terms and Conditions of Service</h1>
            <p className="text-xs text-slate-500 font-mono">Effective: October 2026 | Enterprise Edition</p>
          </div>
        </div>
        <p className="text-sm text-slate-600 leading-relaxed">
          These Terms and Conditions govern the deployment, operational use, and API interactions of GuardMail (Phishing Defense Layer 2.0). By accessing or running this security system, you agree to comply with these terms.
        </p>
      </div>

      {/* Highlights Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-5 rounded-3xl bg-white border border-slate-200/90 shadow-2xs space-y-2">
          <div className="flex items-center space-x-2 text-blue-600">
            <Lock className="w-5 h-5" />
            <h3 className="font-bold text-sm text-slate-900">Authorized Security Use</h3>
          </div>
          <p className="text-xs text-slate-500 leading-relaxed">
            This platform is licensed for defensive threat analysis, authorized mailbox monitoring, and incident triage operations only.
          </p>
        </div>

        <div className="p-5 rounded-3xl bg-white border border-slate-200/90 shadow-2xs space-y-2">
          <div className="flex items-center space-x-2 text-amber-600">
            <AlertTriangle className="w-5 h-5" />
            <h3 className="font-bold text-sm text-slate-900">Automated Actions</h3>
          </div>
          <p className="text-xs text-slate-500 leading-relaxed">
            Automated quarantine and block actions are executed according to user-configured policy rules and confidence thresholds.
          </p>
        </div>

        <div className="p-5 rounded-3xl bg-white border border-slate-200/90 shadow-2xs space-y-2">
          <div className="flex items-center space-x-2 text-emerald-600">
            <CheckCircle2 className="w-5 h-5" />
            <h3 className="font-bold text-sm text-slate-900">Local Ownership</h3>
          </div>
          <p className="text-xs text-slate-500 leading-relaxed">
            You retain exclusive ownership over all local dataset corpora, scan logs, and tenant-specific configuration policies.
          </p>
        </div>
      </div>

      {/* Core Sections */}
      <div className="space-y-4 text-sm text-slate-600 leading-relaxed">
        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-indigo-600" />
            1. License &amp; Operational Scope
          </h2>
          <p>
            The software is provided for cybersecurity defense, email verification, and phishing threat detection. You may not reverse-engineer defensive heuristics to develop counter-evasion exploits.
          </p>
        </section>

        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-indigo-600" />
            2. High-Availability &amp; Fallback SLAs
          </h2>
          <p>
            The system provides dual-tier neural inference utilizing local models with automatic failover to cloud endpoints. System administrators are responsible for maintaining local compute resources.
          </p>
        </section>

        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-indigo-600" />
            3. Disclaimer of Direct Cyber Liability
          </h2>
          <p className="text-xs text-slate-500 leading-relaxed">
            While the 10-Stage Cross-Attention Neural Pipeline and RAG threat databases offer comprehensive detection, no automated system guarantees 100% elimination of zero-day exploits. Organizations should maintain defense-in-depth practices.
          </p>
        </section>

        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-indigo-600" />
            4. Termination and Compliance
          </h2>
          <p>
            This agreement remains in effect while you utilize the platform. You may terminate at any time by halting running daemons and removing local database stores.
          </p>
        </section>
      </div>
    </div>
  );
};
