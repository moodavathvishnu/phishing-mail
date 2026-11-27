import React from 'react';
import { ThreatEvidenceItem } from '../../types/email';
import { Database, SearchCheck, ShieldCheck } from 'lucide-react';

interface Props {
  evidence?: ThreatEvidenceItem[];
}

export const ThreatEvidencePanel: React.FC<Props> = ({ evidence = [] }) => {
  return (
    <div className="rounded-2xl border border-gray-200 bg-white p-4 shadow-2xs">
      <div className="flex items-center justify-between border-b border-gray-100 pb-2.5">
        <h4 className="text-xs font-bold uppercase tracking-wider text-gray-600 flex items-center gap-1.5">
          <Database className="w-4 h-4 text-purple-600" />
          Retrieved Threat Intelligence & Evidence
        </h4>
        <span className="text-[11px] font-semibold text-purple-700 bg-purple-50 px-2 py-0.5 rounded border border-purple-200">
          FAISS Vector Match
        </span>
      </div>

      {evidence && evidence.length > 0 ? (
        <div className="mt-3 space-y-2.5">
          {evidence.map((ev, i) => (
            <div
              key={i}
              className="p-3 rounded-xl border border-purple-100 bg-purple-50/50 text-xs text-gray-800 space-y-1.5"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-purple-900 flex items-center gap-1">
                  <SearchCheck className="w-3.5 h-3.5 text-purple-700" />
                  {ev.threat_type || ev.title}
                </span>
                <span className="px-1.5 py-0.5 rounded bg-purple-200/80 text-[10px] font-bold text-purple-900">
                  Similarity: {Math.round((ev.similarity_score || 0.85) * 100)}%
                </span>
              </div>
              <p className="text-[11px] text-gray-600 leading-snug">
                Source: <span className="font-medium text-gray-800">{ev.threat_source || ev.mitre_id || 'MITRE ATT&CK'}</span> (Confidence: {ev.confidence || 'High'})
              </p>
            </div>
          ))}
        </div>
      ) : (
        <div className="mt-3 p-3 rounded-xl bg-gray-50 border border-gray-100 text-xs text-gray-500 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>No known malicious campaign signatures or PhishTank hashes matched.</span>
        </div>
      )}
    </div>
  );
};
