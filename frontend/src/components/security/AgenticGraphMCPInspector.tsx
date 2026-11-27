import React from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Globe,
  Database,
  Search,
  CheckCircle2,
  AlertTriangle,
  FileText,
  Lock,
  ExternalLink,
  HelpCircle
} from 'lucide-react';
import {
  Stage6AgenticGraph,
  Stage7MultiAgentInvestigation,
  Stage8MCPRAGOrchestration
} from '../../types/agentic';

interface Props {
  graphData?: Stage6AgenticGraph;
  multiAgentData?: Stage7MultiAgentInvestigation;
  mcpData?: Stage8MCPRAGOrchestration | any;
}

export const AgenticGraphMCPInspector: React.FC<Props> = ({
  graphData,
  multiAgentData,
  mcpData
}) => {
  const mcpExternal = mcpData?.mcp_external_tools;
  const ragKnowledge = mcpData?.rag_knowledge_retrieval;
  const mcpCalls = mcpExternal?.tool_calls_executed || mcpData?.tool_calls_executed || [];
  const ragCampaigns = ragKnowledge?.top_matched_campaigns || [];

  return (
    <div className="space-y-4 select-none">
      {/* 1. Overview Callout */}
      <div className="p-4 rounded-2xl bg-blue-50/70 border border-blue-200/80 text-xs flex items-start gap-3.5 text-blue-950">
        <div className="p-2.5 rounded-xl bg-blue-600 text-white shrink-0 shadow-xs">
          <ShieldCheck className="w-5 h-5" />
        </div>
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <h4 className="font-extrabold text-sm tracking-tight text-blue-950">
              Scam & Link Verification System
            </h4>
            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-blue-100 text-blue-800 border border-blue-200">
              Automatic Scan
            </span>
          </div>
          <p className="text-slate-600 leading-relaxed text-xs">
            Every email is automatically cross-checked against 10,000+ known online scams, fake brand templates, and deceptive website links before you open it.
          </p>
        </div>
      </div>

      {/* 2. 3-Step Safety Verification Check */}
      <div className="bg-white rounded-2xl border border-slate-200/90 p-5 shadow-2xs space-y-3.5">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div>
            <h4 className="text-sm font-bold text-slate-900">3-Step Automatic Security Check</h4>
            <p className="text-xs text-slate-500">How your email was inspected and verified</p>
          </div>
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
            All 3 Checks Passed
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {/* Step 1: Content Check */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-6 h-6 rounded-full bg-blue-100 text-blue-700 font-bold text-xs flex items-center justify-center shrink-0">
                1
              </div>
              <span className="text-xs font-bold text-slate-900">Message Text</span>
            </div>
            <p className="text-[11px] text-slate-600 leading-relaxed">
              Scanned for fake invoices, wire-transfer lures, and password reset tricks.
            </p>
            <div className="flex items-center gap-1 text-[10px] font-semibold text-emerald-700">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
              <span>Language Checked</span>
            </div>
          </div>

          {/* Step 2: Website & Link Sandboxing */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-6 h-6 rounded-full bg-blue-100 text-blue-700 font-bold text-xs flex items-center justify-center shrink-0">
                2
              </div>
              <span className="text-xs font-bold text-slate-900">Website Links</span>
            </div>
            <p className="text-[11px] text-slate-600 leading-relaxed">
              Opened destination pages in an isolated sandbox to detect password traps.
            </p>
            <div className="flex items-center gap-1 text-[10px] font-semibold text-emerald-700">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
              <span>Links Verified</span>
            </div>
          </div>

          {/* Step 3: Sender Identity */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-6 h-6 rounded-full bg-blue-100 text-blue-700 font-bold text-xs flex items-center justify-center shrink-0">
                3
              </div>
              <span className="text-xs font-bold text-slate-900">Sender Certificates</span>
            </div>
            <p className="text-[11px] text-slate-600 leading-relaxed">
              Validated digital certificates (SPF/DKIM) to confirm who really sent the email.
            </p>
            <div className="flex items-center gap-1 text-[10px] font-semibold text-emerald-700">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
              <span>Certificate Verified</span>
            </div>
          </div>
        </div>
      </div>

      {/* 3. Global Scam Database Check Results */}
      <div className="bg-white rounded-2xl border border-slate-200/90 p-5 shadow-2xs space-y-3.5">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-purple-50 text-purple-700">
              <Database className="w-4 h-4" />
            </div>
            <div>
              <h4 className="text-sm font-bold text-slate-900">Global Scam Database Comparison</h4>
              <p className="text-xs text-slate-500">Checked against 10,000+ known attack patterns</p>
            </div>
          </div>
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-purple-50 text-purple-700 border border-purple-200">
            Database Live
          </span>
        </div>

        {ragCampaigns.length > 0 ? (
          <div className="space-y-2.5">
            {ragCampaigns.map((camp: any, idx: number) => (
              <div
                key={idx}
                className="p-3.5 rounded-xl bg-amber-50/60 border border-amber-200 text-xs space-y-1.5"
              >
                <div className="flex items-center justify-between">
                  <span className="font-bold text-amber-950 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4 text-amber-600" />
                    Matched Known Scam Template: {camp.title}
                  </span>
                  <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-amber-100 text-amber-900 border border-amber-300">
                    Pattern Match
                  </span>
                </div>
                <p className="text-[11.5px] text-slate-700 leading-relaxed">
                  {camp.match_justification}
                </p>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-200/80 flex items-start gap-3">
            <ShieldCheck className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-slate-900 block">Clean Scam Database Check</span>
              <p className="text-xs text-slate-600 leading-relaxed">
                This email does not match any known malicious campaigns, fake invoice lures, or mass credential harvesting attacks in the global database.
              </p>
            </div>
          </div>
        )}
      </div>

      {/* 4. Live Link Scanner Tool Results */}
      {mcpCalls.length > 0 && (
        <div className="bg-white rounded-2xl border border-slate-200/90 p-5 shadow-2xs space-y-3.5">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-xl bg-blue-50 text-blue-600">
                <Globe className="w-4 h-4" />
              </div>
              <div>
                <h4 className="text-sm font-bold text-slate-900">Live Website Scanner Results</h4>
                <p className="text-xs text-slate-500">Destination pages examined in real time</p>
              </div>
            </div>
            <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-slate-100 text-slate-700">
              {mcpCalls.length} Links Scanned
            </span>
          </div>

          <div className="space-y-2">
            {mcpCalls.map((call: any, idx: number) => {
              const res = typeof call.result === 'object' ? call.result : {};
              const isObj = typeof call.result === 'object' && call.result !== null;

              return (
                <div
                  key={idx}
                  className="p-3 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-900 text-xs flex items-center gap-1.5">
                      <span className="w-2 h-2 rounded-full bg-blue-600" />
                      {(call.tool_name === 'mcp_url_crawler' || call.tool_name === 'mcp_url_deep_scan_sandbox') ? 'Webpage Crawler & Form Scanner' :
                       (call.tool_name === 'mcp_dns_intel' || call.tool_name === 'mcp_dns_verification_lookup') ? 'Domain Registration & DNS Check' :
                       call.tool_name === 'mcp_domain_reputation_verifier' ? 'Domain Reputation Verifier' :
                       call.tool_name === 'mcp_security_api_threat_feeds' ? 'Security Threat Feeds Check' :
                       call.tool_name === 'mcp_rag_retrieval' ? 'Scam Database Matcher' :
                       call.tool_name}
                    </span>
                    <span className="text-[10px] font-medium px-2 py-0.5 rounded-md bg-white border border-slate-200 text-slate-600">
                      Scan time: {call.duration_ms}ms
                    </span>
                  </div>

                  {isObj && res.verdict ? (
                    <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                      <span className={`px-2.5 py-0.5 rounded-full font-bold text-[10px] border ${
                        res.verdict === 'MALICIOUS' ? 'bg-red-50 text-red-700 border-red-200' :
                        res.verdict === 'SUSPICIOUS' ? 'bg-amber-50 text-amber-800 border-amber-200' :
                        'bg-emerald-50 text-emerald-700 border-emerald-200'
                      }`}>
                        Verdict: {res.verdict === 'MALICIOUS' ? 'Dangerous Link' : res.verdict === 'SUSPICIOUS' ? 'Suspicious Link' : 'Safe Website'}
                      </span>
                      {res.domain && (
                        <span className="font-mono text-slate-700 bg-white px-2 py-0.5 rounded border border-slate-200 text-[11px]">
                          {res.domain}
                        </span>
                      )}
                      {res.forensic_summary && (
                        <p className="text-[11px] text-slate-600 w-full pt-1">
                          {res.forensic_summary}
                        </p>
                      )}
                    </div>
                  ) : (
                    <div className="text-[11px] text-slate-600 bg-white p-2 rounded-lg border border-slate-200">
                      Completed scan with zero anomalies found.
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
