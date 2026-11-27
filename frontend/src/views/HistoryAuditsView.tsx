import React, { useState, useEffect } from 'react';
import { History, ShieldCheck, ShieldAlert, AlertTriangle, XCircle, Clock, Eye, RefreshCw } from 'lucide-react';
import { fetchScanHistory, fetchScanStats } from '../services/api';
import { ScanStats } from '../types/agentic';

export const HistoryAuditsView: React.FC = () => {
  const [records, setRecords] = useState<any[]>([]);
  const [stats, setStats] = useState<ScanStats | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [selectedAudit, setSelectedAudit] = useState<any | null>(null);
  const [verdictFilter, setVerdictFilter] = useState<string>('');

  const loadData = async () => {
    setIsLoading(true);
    try {
      const [histData, statsData] = await Promise.all([
        fetchScanHistory(1, 50, verdictFilter || undefined),
        fetchScanStats()
      ]);
      setRecords(histData.records || []);
      setStats(statsData);
    } catch (e) {
      console.error(e);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [verdictFilter]);

  const getVerdictPill = (v: string) => {
    if (v === 'PHISHING') {
      return <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold font-mono bg-red-50 text-red-700 border border-red-200">PHISHING</span>;
    }
    if (v === 'SUSPICIOUS') {
      return <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold font-mono bg-amber-50 text-amber-800 border border-amber-200">SUSPICIOUS</span>;
    }
    return <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold font-mono bg-emerald-50 text-emerald-700 border border-emerald-200">SAFE</span>;
  };

  return (
    <div className="h-full overflow-y-auto max-w-6xl space-y-6 pr-2">
      {/* Header Banner */}
      <div className="bg-white border border-slate-200/90 rounded-3xl p-6 shadow-2xs flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <div className="p-2 rounded-xl bg-indigo-50 text-indigo-600 border border-indigo-100">
              <History className="w-5 h-5" />
            </div>
            <h1 className="text-xl sm:text-2xl font-extrabold text-slate-900 tracking-tight">
              SOC Audit History &amp; Performance Metrics
            </h1>
          </div>
          <p className="text-xs text-slate-500">
            Historical log of email assessments processed through the 10-stage neural-agentic orchestrator.
          </p>
        </div>

        <button
          onClick={loadData}
          disabled={isLoading}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold shadow-xs transition cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
          <span>Refresh Audits</span>
        </button>
      </div>

      {/* KPI Cards */}
      {stats && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="bg-white rounded-2xl border border-slate-200/90 p-5 shadow-2xs">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">Total Scans</div>
            <div className="text-2xl font-black text-slate-900 font-mono mt-1">{stats.total_scans}</div>
          </div>

          <div className="bg-white rounded-2xl border border-red-200/80 p-5 shadow-2xs">
            <div className="text-[11px] font-bold uppercase tracking-wider text-red-600">Phishing Attacks</div>
            <div className="text-2xl font-black text-red-600 font-mono mt-1">{stats.phishing_count}</div>
          </div>

          <div className="bg-white rounded-2xl border border-amber-200/80 p-5 shadow-2xs">
            <div className="text-[11px] font-bold uppercase tracking-wider text-amber-600">Suspicious Flagged</div>
            <div className="text-2xl font-black text-amber-600 font-mono mt-1">{stats.suspicious_count}</div>
          </div>

          <div className="bg-white rounded-2xl border border-emerald-200/80 p-5 shadow-2xs">
            <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-600">Verified Safe</div>
            <div className="text-2xl font-black text-emerald-600 font-mono mt-1">{stats.safe_count}</div>
          </div>
        </div>
      )}

      {/* Filter Tabs */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div className="flex bg-white p-1 rounded-xl border border-slate-200 shadow-2xs">
          {[
            { label: 'All Audits', val: '' },
            { label: 'Phishing', val: 'PHISHING' },
            { label: 'Suspicious', val: 'SUSPICIOUS' },
            { label: 'Safe', val: 'SAFE' }
          ].map((tab) => (
            <button
              key={tab.val}
              onClick={() => setVerdictFilter(tab.val)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                verdictFilter === tab.val
                  ? 'bg-slate-900 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <span className="text-xs font-medium text-slate-500">
          Showing {records.length} audit record{records.length === 1 ? '' : 's'}
        </span>
      </div>

      {/* Audit Log Table */}
      <div className="bg-white rounded-2xl border border-slate-200/90 overflow-hidden shadow-2xs">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 font-mono uppercase text-[10px] border-b border-slate-200">
              <tr>
                <th className="py-3.5 px-4">Verdict</th>
                <th className="py-3.5 px-4">Subject</th>
                <th className="py-3.5 px-4">Sender</th>
                <th className="py-3.5 px-4">Risk / Conf</th>
                <th className="py-3.5 px-4">Latency</th>
                <th className="py-3.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-sans">
              {records.length > 0 ? (
                records.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-3 px-4 whitespace-nowrap">
                      {getVerdictPill(r.verdict)}
                    </td>
                    <td className="py-3 px-4 font-semibold text-slate-900 max-w-xs truncate">
                      {r.subject}
                    </td>
                    <td className="py-3 px-4 text-slate-500 font-mono text-[11px] max-w-xs truncate">
                      {r.sender}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-mono">
                      <span className="text-slate-900 font-bold">{r.final_risk_score}</span>
                      <span className="text-slate-400 text-[10px]">/100</span>
                      <span className="text-slate-500 text-[10px] ml-1.5">({r.confidence_score}%)</span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-mono text-slate-500 text-[11px]">
                      {r.latency_ms} ms
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        onClick={() => setSelectedAudit(r)}
                        className="px-3 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-[11px] transition cursor-pointer"
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="text-center py-10 text-slate-400">
                    No scan audits recorded yet. Run an analysis in Live Threat Lab!
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Modal Detail View */}
      {selectedAudit && (
        <div className="fixed inset-0 bg-slate-900/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-white rounded-3xl border border-slate-200 p-6 max-w-2xl w-full shadow-2xl space-y-4">
            <div className="flex justify-between items-start gap-4">
              <div>
                <div className="flex items-center space-x-2">
                  {getVerdictPill(selectedAudit.verdict)}
                  <span className="text-xs text-slate-400 font-mono">{selectedAudit.id}</span>
                </div>
                <h3 className="text-base font-bold text-slate-900 mt-2">{selectedAudit.subject}</h3>
                <p className="text-xs text-slate-500 font-mono mt-0.5">{selectedAudit.sender}</p>
              </div>
              <button
                onClick={() => setSelectedAudit(null)}
                className="text-slate-400 hover:text-slate-700 text-sm font-bold px-2.5 py-1 bg-slate-100 rounded-xl cursor-pointer"
              >
                ✕
              </button>
            </div>

            <div className="bg-slate-50 p-4 rounded-2xl border border-slate-200 space-y-1.5">
              <div className="text-[11px] font-bold text-blue-600 uppercase tracking-wider">Executive Summary</div>
              <p className="text-xs text-slate-700 leading-relaxed">{selectedAudit.executive_summary || 'No summary available.'}</p>
            </div>

            <div className="grid grid-cols-3 gap-3 text-center text-xs">
              <div className="bg-slate-50 p-3 rounded-2xl border border-slate-200">
                <div className="text-slate-500 text-[10px] font-semibold uppercase">Content Risk</div>
                <div className="font-bold text-slate-900 mt-1">{selectedAudit.content_risk_level}</div>
              </div>
              <div className="bg-slate-50 p-3 rounded-2xl border border-slate-200">
                <div className="text-slate-500 text-[10px] font-semibold uppercase">URL Risk</div>
                <div className="font-bold text-slate-900 mt-1">{selectedAudit.url_risk_level}</div>
              </div>
              <div className="bg-slate-50 p-3 rounded-2xl border border-slate-200">
                <div className="text-slate-500 text-[10px] font-semibold uppercase">Auth Risk</div>
                <div className="font-bold text-slate-900 mt-1">{selectedAudit.auth_risk_level}</div>
              </div>
            </div>

            <div className="pt-2 flex justify-end">
              <button
                onClick={() => setSelectedAudit(null)}
                className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-xs font-bold text-white cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
