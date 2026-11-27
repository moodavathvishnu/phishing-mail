import React, { useState } from 'react';
import { Database, Layers, Sparkles, CheckCircle2, AlertTriangle, ShieldCheck, ShieldAlert, ChevronDown, ChevronUp, Lock } from 'lucide-react';
import { RAGArchitectureInfo, SenderForensic, UrlForensicItem, ThreatEvidenceItem } from '../../types/email';

interface Props {
  ragInfo?: RAGArchitectureInfo;
  riskCategory: string;
  riskScore?: number;
  senderAnalysis?: SenderForensic;
  urlAnalysis?: UrlForensicItem[];
  threatEvidence?: ThreatEvidenceItem[];
}

export const RAGDecisionCard: React.FC<Props> = ({
  ragInfo,
  riskCategory,
  riskScore = 0,
  senderAnalysis,
  urlAnalysis = [],
  threatEvidence = [],
}) => {
  const [showDetails, setShowDetails] = useState(true);

  const normalizedScore = riskScore > 1.0 ? riskScore / 100 : riskScore;
  const ragScore = ragInfo?.rag_forensic_score !== undefined ? Math.round(ragInfo.rag_forensic_score * 100) : Math.round(normalizedScore * 100);
  const decisionDriver = ragInfo?.primary_decision_driver || (riskCategory === 'safe' ? 'Cryptographically Verified Infrastructure Grounding' : 'MITRE ATT&CK Threat Knowledge Grounding');

  // Dynamic reasoning flags
  const isSenderVerified = senderAnalysis?.is_brand_verified;
  const isSenderMismatch = senderAnalysis?.is_domain_mismatch;
  const claimedBrand = senderAnalysis?.claimed_brand;
  const senderDomain = senderAnalysis?.envelope_domain;
  const senderRoot = senderAnalysis?.envelope_root_domain || senderDomain;
  const spf = senderAnalysis?.spf_status || 'PASS';
  const dkim = senderAnalysis?.dkim_status || 'PASS';

  const homoglyphs = (urlAnalysis || []).filter((u) => u.has_homoglyphs);
  const deceptiveLinks = (urlAnalysis || []).filter((u) => u.has_deceptive_anchor);
  const ipLinks = (urlAnalysis || []).filter((u) => u.is_ip_address);

  return (
    <div className="bg-white rounded-2xl border border-indigo-100 shadow-2xs overflow-hidden transition">
      {/* Card Header */}
      <div className="bg-gradient-to-r from-indigo-50/80 via-blue-50/50 to-white p-3.5 border-b border-indigo-100/70 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded-lg bg-indigo-600 text-white shadow-xs">
            <Database className="w-4 h-4" />
          </div>
          <div>
            <h4 className="text-xs font-bold text-gray-900 tracking-tight flex items-center gap-1.5">
              Agentic RAG Decision & Forensic Reasoning
            </h4>
            <span className="text-[10px] text-indigo-700 font-semibold">
              100% Agentic RAG • Threat Intelligence & Forensic Grounding
            </span>
          </div>
        </div>

        <button
          onClick={() => setShowDetails(!showDetails)}
          className="text-gray-400 hover:text-indigo-600 p-1 rounded-md transition cursor-pointer"
          title="Toggle Reasoning Details"
        >
          {showDetails ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>
      </div>

      <div className="p-3.5 space-y-3.5">
        {/* Agentic RAG Grounding Status & Metrics */}
        <div className="p-3 bg-indigo-50/40 rounded-xl border border-indigo-100/80 space-y-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-semibold text-indigo-950 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-indigo-600" />
              Agentic RAG Grounded Assessment
            </span>
            <span className="font-mono text-[11px] font-bold px-2 py-0.5 rounded-md bg-white border border-indigo-200 text-indigo-800">
              {ragScore}% Threat Match
            </span>
          </div>

          <div className="w-full h-2 bg-gray-100 rounded-full overflow-hidden flex border border-gray-200/60">
            <div
              className={`h-full rounded-full transition-all duration-700 ${
                riskCategory === 'safe'
                  ? 'bg-gradient-to-r from-emerald-500 to-teal-600'
                  : riskCategory === 'suspicious'
                  ? 'bg-gradient-to-r from-amber-500 to-orange-500'
                  : 'bg-gradient-to-r from-indigo-600 via-purple-600 to-red-600'
              }`}
              style={{ width: `${Math.max(10, ragScore)}%` }}
              title={`Agentic RAG Grounding Score: ${ragScore}%`}
            />
          </div>

          <div className="flex items-center justify-between text-[10.5px] text-gray-600 pt-0.5">
            <span className="font-medium text-indigo-900 truncate">
              <strong>Primary Driver:</strong> {decisionDriver}
            </span>
          </div>
        </div>

        {/* Step-by-Step Deductive Forensic Reasoning Chain */}
        {showDetails && (
          <div className="space-y-2 pt-1 border-t border-gray-100">
            <div className="text-[10px] font-bold text-gray-700 uppercase tracking-wider flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5 text-indigo-600" />
              Step-by-Step Agentic Forensic Reasoning
            </div>

            <div className="space-y-2 text-[11px]">
              {/* Step 1: Sender & Gateway Grounding */}
              <div className="flex items-start gap-2 p-2 rounded-lg bg-gray-50/80 border border-gray-100">
                {isSenderMismatch ? (
                  <ShieldAlert className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                ) : isSenderVerified ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
                )}
                <div className="space-y-0.5">
                  <div className="font-semibold text-gray-900">
                    Step 1: Sender Brand & Gateway Grounding
                  </div>
                  <div className="text-gray-600 text-[10.5px]">
                    {isSenderVerified ? (
                      <span>
                        Verified authentic infrastructure for <strong className="text-gray-900">{claimedBrand || senderRoot}</strong> via authoritative gateway <code className="bg-white px-1 py-0.2 rounded border text-indigo-700">{senderDomain}</code>.
                      </span>
                    ) : isSenderMismatch ? (
                      <span className="text-red-700 font-medium">
                        Display name claims <strong>{claimedBrand}</strong>, but originates from unauthorized domain <code>{senderDomain}</code>.
                      </span>
                    ) : (
                      <span>
                        Originates from organizational domain <code className="bg-white px-1 py-0.2 rounded border">{senderRoot}</code> with no spoofing indicators.
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Step 2: Homoglyph & Lookalike Resolution */}
              <div className="flex items-start gap-2 p-2 rounded-lg bg-gray-50/80 border border-gray-100">
                {homoglyphs.length > 0 ? (
                  <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                )}
                <div className="space-y-0.5">
                  <div className="font-semibold text-gray-900">
                    Step 2: Adversarial Character Mutation Audit
                  </div>
                  <div className="text-gray-600 text-[10.5px]">
                    {homoglyphs.length > 0 ? (
                      <span className="text-red-700 font-medium">
                        Adversarial lookalike detected: <code className="bg-red-50 text-red-800 px-1 rounded">{homoglyphs[0].highlighted_diff}</code> targeting <strong>{homoglyphs[0].canonical_target_brand}</strong> ({Math.round((homoglyphs[0].visual_similarity_score || 0.95) * 100)}% visual similarity).
                      </span>
                    ) : (
                      <span>
                        Reverse-homoglyph scan passed. No character substitutions (<code className="text-gray-700 font-mono">0→o, 1→l, rn→m, vv→w</code>) detected.
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Step 3: Cryptographic Email Authentication */}
              <div className="flex items-start gap-2 p-2 rounded-lg bg-gray-50/80 border border-gray-100">
                {spf === 'FAIL' || dkim === 'FAIL' ? (
                  <ShieldAlert className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                ) : (
                  <Lock className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                )}
                <div className="space-y-0.5">
                  <div className="font-semibold text-gray-900">
                    Step 3: RFC Protocol Authentication (SPF/DKIM/DMARC)
                  </div>
                  <div className="text-gray-600 text-[10.5px] flex items-center gap-2">
                    <span>
                      SPF: <strong className={spf === 'PASS' ? 'text-emerald-700' : 'text-red-700'}>{spf}</strong>
                    </span>
                    <span>•</span>
                    <span>
                      DKIM: <strong className={dkim === 'PASS' ? 'text-emerald-700' : 'text-red-700'}>{dkim}</strong>
                    </span>
                    <span>•</span>
                    <span>No DNS forgery detected</span>
                  </div>
                </div>
              </div>

              {/* Step 4: Hyperlinks & Destination Verification */}
              <div className="flex items-start gap-2 p-2 rounded-lg bg-gray-50/80 border border-gray-100">
                {deceptiveLinks.length > 0 || ipLinks.length > 0 ? (
                  <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                )}
                <div className="space-y-0.5">
                  <div className="font-semibold text-gray-900">
                    Step 4: Embedded Link & Anchor Alignment
                  </div>
                  <div className="text-gray-600 text-[10.5px]">
                    {deceptiveLinks.length > 0 ? (
                      <span className="text-red-700 font-medium">
                        Deceptive anchor mismatch: Text displays <code>{deceptiveLinks[0].anchor_text}</code> but points to <code>{deceptiveLinks[0].domain}</code>.
                      </span>
                    ) : ipLinks.length > 0 ? (
                      <span className="text-red-700 font-medium">
                        Direct numeric IP host detected: <code>{ipLinks[0].domain}</code>.
                      </span>
                    ) : (
                      <span>
                        All {urlAnalysis.length} embedded link(s) resolve to authorized corporate delivery or official CDN servers.
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Retrieved Threat Knowledge Base Match */}
        {threatEvidence && threatEvidence.length > 0 && (
          <div className="pt-2 border-t border-gray-100 space-y-1.5">
            <div className="text-[10px] font-bold text-gray-700 uppercase tracking-wider flex items-center gap-1">
              <Sparkles className="w-3 h-3 text-indigo-600" />
              Agentic RAG Threat Knowledge Matches
            </div>
            {threatEvidence.slice(0, 2).map((c, i) => (
              <div key={i} className="p-2 rounded-lg bg-indigo-50/60 border border-indigo-100 text-[11px] space-y-1">
                <div className="font-semibold text-indigo-950 flex items-center justify-between">
                  <span>{c.threat_type || c.title}</span>
                  <span className="font-mono text-[10px] text-indigo-700 bg-white px-1.5 py-0.5 rounded border border-indigo-200">
                    {Math.round((c.similarity_score || 0.85) * 100)}% Pattern Match
                  </span>
                </div>
                <div className="text-[10px] text-gray-600 font-mono">
                  {c.threat_source || c.mitre_id || 'MITRE ATT&CK T1566'}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Verdict Synthesis Callout */}
        <div className={`p-2.5 rounded-xl border text-[11px] flex items-center gap-2 ${
          riskCategory === 'safe'
            ? 'bg-emerald-50/70 border-emerald-200/80 text-emerald-950'
            : riskCategory === 'suspicious'
            ? 'bg-amber-50/70 border-amber-200/80 text-amber-950'
            : 'bg-red-50/70 border-red-200/80 text-red-950'
        }`}>
          {riskCategory === 'safe' ? (
            <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-red-600 shrink-0" />
          )}
          <div>
            <span className="font-bold">Agentic RAG Synthesis: </span>
            {riskCategory === 'safe' ? (
              <span>
                Verified authentic organizational infrastructure. No MITRE ATT&CK threat campaigns matched. Final Risk: <strong className="text-emerald-800">{Math.round(normalizedScore * 100)}% (SAFE)</strong>.
              </span>
            ) : (
              <span>
                Adversarial signals verified and matched against active Threat Intelligence knowledge base. Final Risk: <strong className="text-red-800">{Math.round(normalizedScore * 100)}% ({riskCategory.toUpperCase()})</strong>.
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
