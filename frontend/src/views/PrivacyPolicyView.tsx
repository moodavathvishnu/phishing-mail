import React from 'react';
import { Shield, Lock, EyeOff, Server, KeyRound, HardDrive, CheckCircle2 } from 'lucide-react';

export const PrivacyPolicyView: React.FC = () => {
  return (
    <div className="h-full overflow-y-auto max-w-5xl mx-auto px-4 sm:px-6 py-6 space-y-6 text-slate-700 pr-2">
      {/* Header */}
      <div className="bg-white rounded-3xl border border-slate-200/90 p-6 sm:p-8 shadow-2xs space-y-3">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 rounded-2xl bg-blue-50 text-blue-600 border border-blue-200/80">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-extrabold text-slate-950 tracking-tight">Enterprise Privacy Policy</h1>
            <p className="text-xs text-slate-500 font-mono">Last updated: October 2026 | Version 2.4.0</p>
          </div>
        </div>
        <p className="text-sm text-slate-600 leading-relaxed">
          This Privacy Policy outlines how GuardMail (Phishing Defense Layer 2.0) handles email metadata, network indicators, and cryptographic tokens. We maintain a strict local-first, zero-telemetry architecture.
        </p>
      </div>

      {/* Highlights Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-5 rounded-3xl bg-white border border-slate-200/90 shadow-2xs space-y-2">
          <div className="flex items-center space-x-2 text-blue-600">
            <Server className="w-5 h-5" />
            <h3 className="font-bold text-sm text-slate-900">Local-First Inference</h3>
          </div>
          <p className="text-xs text-slate-500 leading-relaxed">
            Email bodies and raw MIME payloads are parsed locally on your designated server. Data is never shared with advertising networks.
          </p>
        </div>

        <div className="p-5 rounded-3xl bg-white border border-slate-200/90 shadow-2xs space-y-2">
          <div className="flex items-center space-x-2 text-indigo-600">
            <KeyRound className="w-5 h-5" />
            <h3 className="font-bold text-sm text-slate-900">AES-256 Token Vault</h3>
          </div>
          <p className="text-xs text-slate-500 leading-relaxed">
            Google OAuth 2.0 refresh tokens are encrypted at rest using industry-standard AES-256 Fernet authenticated encryption.
          </p>
        </div>

        <div className="p-5 rounded-3xl bg-white border border-slate-200/90 shadow-2xs space-y-2">
          <div className="flex items-center space-x-2 text-emerald-600">
            <EyeOff className="w-5 h-5" />
            <h3 className="font-bold text-sm text-slate-900">Zero Data Selling</h3>
          </div>
          <p className="text-xs text-slate-500 leading-relaxed">
            No behavioral analytics, email content, or customer telemetry are sold, monetized, or used for cross-organization training.
          </p>
        </div>
      </div>

      {/* Core Policy Sections */}
      <div className="space-y-4 text-sm text-slate-600 leading-relaxed">
        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-blue-600" />
            1. Information Processed by Security Pipelines
          </h2>
          <p>
            When an email is analyzed through the 10-Stage Agentic Security Layer, the system extracts only the data strictly necessary to determine threat likelihood:
          </p>
          <ul className="list-disc list-inside space-y-1 text-xs text-slate-500 ml-2 font-mono">
            <li>RFC 5322 Email Headers (Return-Path, Authentication-Results, Received, DKIM-Signature)</li>
            <li>Embedded URLs and hyperlink anchor targets</li>
            <li>Sanitized text body tokens for semantic sentiment and intent classification</li>
            <li>Attachment metadata, file hashes, and MIME type representations</li>
          </ul>
        </section>

        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-blue-600" />
            2. Google API Services User Data Policy Compliance
          </h2>
          <p>
            The application accesses Gmail API scopes (<code className="text-xs bg-slate-100 px-1.5 py-0.5 rounded">gmail.readonly</code>) solely to pull incoming messages for real-time security auditing.
          </p>
          <p className="text-xs text-slate-500">
            In compliance with the Google API Services User Data Policy, including the Limited Use requirements, our tool does not transfer user data to third parties unless necessary to provide or improve security features or comply with applicable law.
          </p>
        </section>

        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-blue-600" />
            3. Data Retention and Deletion
          </h2>
          <p>
            Audit logs and forensic reports are stored in your local SQLite database instance with WAL mode enabled. Administrators have full autonomy to purge audit histories or revoke Google OAuth credentials at any time via Settings.
          </p>
        </section>

        <section className="bg-white rounded-3xl border border-slate-200/90 p-6 shadow-2xs space-y-3">
          <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-blue-600" />
            4. Security Standards &amp; Administrative Contacts
          </h2>
          <p>
            We adhere to Zero-Trust network architecture standards. For any questions regarding privacy practices, please contact your internal security administrator.
          </p>
        </section>
      </div>
    </div>
  );
};
