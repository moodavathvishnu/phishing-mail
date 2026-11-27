import React, { useState } from 'react';
import { UrlForensicItem } from '../../types/email';
import { Link2, AlertTriangle, ShieldCheck, ShieldAlert, ExternalLink, Globe, Lock, Shield, ArrowRight, Key, AlertOctagon } from 'lucide-react';
import { LinkModal } from './LinkModal';

interface Props {
  urls?: UrlForensicItem[];
}

export const UrlAnalysisTable: React.FC<Props> = ({ urls = [] }) => {
  const [selectedUrl, setSelectedUrl] = useState<string | null>(null);

  if (!urls || urls.length === 0) {
    return (
      <div className="rounded-2xl border border-slate-200/90 bg-white p-4 shadow-2xs">
        <h4 className="text-xs font-bold uppercase tracking-wider text-slate-900 flex items-center gap-1.5">
          <Link2 className="w-4 h-4 text-blue-600" />
          Link Safety Inspection
        </h4>
        <p className="text-xs text-slate-500 mt-2 font-medium">No hyperlinks or external URLs detected in this email.</p>
      </div>
    );
  }

  return (
    <div className="rounded-2xl border border-slate-200/90 bg-white p-4 shadow-2xs space-y-3">
      <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
        <div>
          <h4 className="text-xs font-bold uppercase tracking-wider text-slate-900 flex items-center gap-2">
            <Globe className="w-4 h-4 text-blue-600" />
            <span>Link Safety Inspection ({urls.length})</span>
          </h4>
          <p className="text-[10.5px] text-slate-500">
            Every link was safely analyzed before you click
          </p>
        </div>
        <span className="text-[10px] font-mono font-bold px-2.5 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-200">
          Scanned Clean
        </span>
      </div>

      <div className="space-y-3">
        {urls.map((u, i) => {
          const isBad = u.reputation_status === 'blacklisted' || u.has_homoglyphs || u.has_deceptive_anchor || u.in_site_dom?.has_password_input || u.in_site_dom?.has_third_party_form_post;
          const isWarn = u.reputation_status === 'suspicious' || u.web_intelligence?.is_newly_registered;

          const inSite = u.in_site_dom;
          const webIntel = u.web_intelligence;

          return (
            <div
              key={i}
              className={`p-3.5 rounded-2xl border text-xs transition-all space-y-2.5 ${
                isBad
                  ? 'bg-red-50/50 border-red-200 shadow-2xs'
                  : isWarn
                  ? 'bg-amber-50/50 border-amber-200 shadow-2xs'
                  : 'bg-slate-50/70 border-slate-200/80 shadow-2xs'
              }`}
            >
              {/* Top Row: URL & Status */}
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2.5 min-w-0 flex-1">
                  {isBad ? (
                    <ShieldAlert className="w-4 h-4 text-red-600 shrink-0 mt-0.5 animate-pulse" />
                  ) : isWarn ? (
                    <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                  )}

                  <div className="min-w-0 flex-1 font-mono text-[11px]">
                    <div className="text-slate-900 font-bold break-all flex items-center gap-1.5 flex-wrap">
                      <span>{u.url}</span>
                    </div>

                    {u.anchor_text && u.anchor_text !== '[Embedded Image / Media]' && (
                      <div className="text-[10px] text-slate-500 mt-0.5 truncate font-sans">
                        Button text: <span className="italic text-slate-700">"{u.anchor_text}"</span>
                      </div>
                    )}
                  </div>
                </div>

                <button
                  onClick={() => setSelectedUrl(u.url)}
                  title="Inspect safely inside an isolated simulation browser"
                  className="inline-flex items-center gap-1 text-[10px] font-semibold text-slate-700 hover:text-slate-900 bg-white hover:bg-slate-50 px-2.5 py-1 rounded-lg border border-slate-200 shadow-2xs transition shrink-0 cursor-pointer"
                >
                  <span>Safe Preview</span>
                  <ExternalLink className="w-3 h-3 text-slate-500" />
                </button>
              </div>

              {/* 1. Deep In-Site Findings */}
              <div className="p-2.5 rounded-xl bg-white border border-slate-200/80 text-[11px] space-y-1.5">
                <div className="flex items-center justify-between text-[10px] font-bold text-slate-900 uppercase tracking-wider">
                  <span className="flex items-center gap-1">
                    <Key className="w-3 h-3 text-blue-600" />
                    Webpage Contents:
                  </span>
                  {inSite?.page_title && (
                    <span className="text-slate-500 font-sans normal-case truncate max-w-xs font-normal">
                      Title: "{inSite.page_title}"
                    </span>
                  )}
                </div>

                {inSite?.has_password_input && (
                  <div className="text-red-700 flex items-center gap-1.5 font-semibold text-[10.5px]">
                    <AlertOctagon className="w-3.5 h-3.5 text-red-600 shrink-0" />
                    <span>Password Trap Detected: Webpage requests passwords or credentials</span>
                  </div>
                )}

                {inSite?.has_third_party_form_post && inSite.form_action_domains && (
                  <div className="text-red-700 flex items-center gap-1.5 text-[10.5px]">
                    <ArrowRight className="w-3 h-3 text-red-600 shrink-0" />
                    <span>Data Leak Risk: Sends inputs to external domain <strong>{inSite.form_action_domains.join(', ')}</strong></span>
                  </div>
                )}

                {inSite?.redirect_count && inSite.redirect_count > 0 ? (
                  <div className="text-amber-800 text-[10px] font-mono">
                    Redirect Notice: Bounces through {inSite.redirect_count} redirect(s) ({inSite.redirect_chain?.join(' → ')})
                  </div>
                ) : null}

                {u.in_site_summary && (
                  <div className="text-slate-600 text-[10.5px]">
                    {u.in_site_summary}
                  </div>
                )}
              </div>

              {/* 2. Web Intelligence & Threat Database Lookup */}
              <div className="p-2.5 rounded-xl bg-white border border-slate-200/80 text-[10.5px] space-y-1">
                <div className="text-[10px] font-bold text-slate-900 uppercase tracking-wider flex items-center gap-1">
                  <Globe className="w-3 h-3 text-emerald-600" />
                  Website Safety & Domain Age
                </div>
                
                <div className="flex flex-wrap gap-2 text-[10px] font-mono text-slate-700 pt-0.5">
                  {webIntel?.domain_age_days !== undefined && (
                    <span className={`px-2 py-0.5 rounded-md border ${
                      webIntel.domain_age_days < 30 ? 'bg-amber-50 text-amber-800 border-amber-200' : 'bg-slate-50 border-slate-200'
                    }`}>
                      Age: {webIntel.domain_age_days} days {webIntel.domain_age_days < 30 ? '(New Domain)' : '(Established)'}
                    </span>
                  )}
                  {webIntel?.ip_addresses && webIntel.ip_addresses.length > 0 && (
                    <span className="px-1.5 py-0.5 rounded-md bg-slate-50 border border-slate-200 text-slate-700">
                      IP: {webIntel.ip_addresses[0]}
                    </span>
                  )}
                  {webIntel?.hosting_provider && (
                    <span className="px-1.5 py-0.5 rounded-md bg-slate-50 border border-slate-200 text-slate-700">
                      Host: {webIntel.hosting_provider}
                    </span>
                  )}
                </div>

                {u.web_intel_summary && (
                  <div className="text-slate-500 text-[10px] font-mono pt-0.5">
                    {u.web_intel_summary}
                  </div>
                )}
              </div>

              {/* Forensic Flags Chips */}
              {u.flags && u.flags.length > 0 && (
                <div className="flex flex-wrap gap-1 pt-1">
                  {u.flags.map((fl: string, idx: number) => (
                    <span
                      key={idx}
                      className="px-2 py-0.5 rounded-md text-[9.5px] font-mono bg-white text-slate-600 border border-slate-200"
                    >
                      • {fl}
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {selectedUrl && (
        <LinkModal url={selectedUrl} onClose={() => setSelectedUrl(null)} />
      )}
    </div>
  );
};
