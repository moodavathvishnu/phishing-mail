import React, { useState, useEffect } from 'react';
import {
  BarChart3,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Mail,
  Zap,
  CheckCircle2,
  TrendingUp,
  Activity,
  ArrowRight,
  Download,
  Calendar,
  Lock,
  FileText,
  Search,
  ExternalLink,
  Filter,
  LifeBuoy,
  HelpCircle,
  Sparkles
} from 'lucide-react';
import { api } from '../services/api';
import { DashboardStats } from '../types/email';
import { SecurityBadge } from '../components/inbox/SecurityBadge';

interface Props {
  onSelectEmail: (id: string) => void;
}

export const DashboardView: React.FC<Props> = ({ onSelectEmail }) => {
  const [stats, setStats] = useState<any | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [timeRange, setTimeRange] = useState<'24h' | '7d' | '30d' | 'all'>('all');
  const [activeTab, setActiveTab] = useState<'all' | 'phishing' | 'suspicious'>('all');

  const loadStats = () => {
    setIsLoading(true);
    api.getDashboardStats(timeRange)
      .then((data) => setStats(data))
      .catch(console.error)
      .finally(() => setIsLoading(false));
  };

  useEffect(() => {
    loadStats();
  }, [timeRange]);

  const handleExportReport = () => {
    if (!stats) return;
    const report = {
      title: "GuardMail Protection & Threat Report",
      generated_at: new Date().toISOString(),
      time_range: timeRange,
      summary: stats.summary,
      risk_distribution: stats.risk_distribution,
      top_targeted_brands: stats.top_targeted_brands,
      recent_threats: stats.recent_threats,
      protection_status: "ACTIVE PROTECTION"
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `GuardMail_Threat_Report_${new Date().toISOString().slice(0,10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCSV = () => {
    if (!stats || !stats.recent_threats) return;
    const headers = ["ID", "Sender", "Subject", "Verdict", "Risk Score", "Received At"];
    const rows = stats.recent_threats.map((t: any) => [
      t.id,
      `"${t.sender_email || t.sender_name || ''}"`,
      `"${(t.subject || '').replace(/"/g, '""')}"`,
      t.risk_category.toUpperCase(),
      t.risk_score <= 1.0 ? Math.round(t.risk_score * 100) : Math.round(t.risk_score),
      t.received_at || ''
    ]);
    const csvContent = "data:text/csv;charset=utf-8," + [headers.join(','), ...rows.map((e: any[]) => e.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `GuardMail_Threat_Incidents_${new Date().toISOString().slice(0,10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const summary = stats?.summary || {
    total_analyzed: 0,
    safe_count: 0,
    suspicious_count: 0,
    phishing_count: 0,
    high_risk_count: 0,
    inbox_safety_percentage: 100.0,
  };

  const filteredThreats = (stats?.recent_threats || []).filter((t: any) => {
    if (activeTab === 'all') return true;
    if (activeTab === 'phishing') return t.risk_category === 'phishing';
    if (activeTab === 'suspicious') return t.risk_category === 'suspicious';
    return true;
  });

  return (
    <div className="h-full overflow-y-auto space-y-6 pr-2 max-w-6xl">
      
      {/* 1. Header Banner */}
      <div className="bg-white border border-slate-200/90 rounded-3xl p-6 shadow-2xs flex flex-col lg:flex-row lg:items-center justify-between gap-5 relative overflow-hidden">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700 text-xs font-bold uppercase tracking-wider">
              Safety Overview
            </span>
            <span className="flex items-center gap-1.5 text-xs font-semibold text-emerald-700 bg-emerald-50 px-2.5 py-0.5 rounded-full border border-emerald-200">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
              Active Protection
            </span>
          </div>
          <h2 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900">
            Threat & Safety Intelligence Report
          </h2>
          <p className="text-xs text-slate-500 max-w-2xl leading-relaxed">
            Real-time mailbox defense metrics, blocked malicious lures, and verified safe sender statistics.
          </p>
        </div>

        {/* Time Filters & Export Actions */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex bg-slate-100 p-1 rounded-xl border border-slate-200 text-xs font-semibold">
            {(['24h', '7d', '30d', 'all'] as const).map((r) => (
              <button
                key={r}
                onClick={() => setTimeRange(r)}
                className={`px-3 py-1.5 rounded-lg text-xs font-bold transition cursor-pointer ${
                  timeRange === r
                    ? 'bg-slate-900 text-white shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {r.toUpperCase()}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleExportCSV}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold text-slate-700 bg-white hover:bg-slate-50 border border-slate-200 shadow-2xs transition cursor-pointer"
              title="Export Incidents as CSV Spreadsheet"
            >
              <FileText className="w-3.5 h-3.5 text-slate-500" />
              <span>Export CSV</span>
            </button>

            <button
              onClick={handleExportReport}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-bold text-white bg-slate-900 hover:bg-slate-800 shadow-xs transition cursor-pointer active:scale-95"
              title="Download Full JSON Executive Case File"
            >
              <Download className="w-3.5 h-3.5 text-white" />
              <span>Download Report</span>
            </button>
          </div>
        </div>
      </div>

      {/* 2. Primary KPI Cards Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        
        {/* Card 1: Total Scanned */}
        <div className="bg-white p-5 rounded-2xl border border-slate-200/90 shadow-2xs hover:border-slate-300 transition space-y-1">
          <div className="flex items-center justify-between text-slate-500 mb-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Total Scanned</span>
            <div className="p-2 rounded-xl bg-blue-50 text-blue-600 border border-blue-100">
              <Mail className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-black text-slate-900 font-mono">{summary.total_analyzed}</div>
          <div className="flex items-center gap-1 text-xs text-blue-700 font-semibold pt-1">
            <TrendingUp className="w-3.5 h-3.5 text-blue-600" />
            <span>100% Inspected & Cleaned</span>
          </div>
        </div>

        {/* Card 2: Verified Safe */}
        <div className="bg-white p-5 rounded-2xl border border-slate-200/90 shadow-2xs hover:border-emerald-200 transition space-y-1">
          <div className="flex items-center justify-between text-slate-500 mb-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-emerald-700">Verified Safe</span>
            <div className="p-2 rounded-xl bg-emerald-50 text-emerald-600 border border-emerald-100">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-black text-emerald-600 font-mono">{summary.safe_count}</div>
          <div className="flex items-center gap-1 text-xs text-emerald-700 font-semibold pt-1">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
            <span>Authentic Messages</span>
          </div>
        </div>

        {/* Card 3: Suspicious Flags */}
        <div className="bg-white p-5 rounded-2xl border border-slate-200/90 shadow-2xs hover:border-amber-200 transition space-y-1">
          <div className="flex items-center justify-between text-slate-500 mb-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-amber-800">Needs Review</span>
            <div className="p-2 rounded-xl bg-amber-50 text-amber-600 border border-amber-100">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-black text-amber-600 font-mono">{summary.suspicious_count}</div>
          <div className="flex items-center gap-1 text-xs text-amber-800 font-semibold pt-1">
            <span>External Domain / Caution</span>
          </div>
        </div>

        {/* Card 4: Blocked Phishing */}
        <div className="bg-white p-5 rounded-2xl border border-slate-200/90 shadow-2xs hover:border-red-200 transition space-y-1">
          <div className="flex items-center justify-between text-slate-500 mb-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-red-700">Blocked Attacks</span>
            <div className="p-2 rounded-xl bg-red-50 text-red-600 border border-red-100">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="text-3xl font-black text-red-600 font-mono">{summary.phishing_count}</div>
          <div className="flex items-center gap-1 text-xs text-red-700 font-semibold pt-1">
            <span>Threats Neutralized</span>
          </div>
        </div>

      </div>

      {/* 3. Threat Distribution Breakdown & Targeted Brands */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* Risk Distribution Card */}
        <div className="bg-white p-6 rounded-2xl border border-slate-200/90 shadow-2xs space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Mailbox Health Distribution</h3>
              <p className="text-xs text-slate-500">Breakdown of safe vs. blocked messages</p>
            </div>
            <span className="text-xs font-mono font-bold text-emerald-700 bg-emerald-50 px-2.5 py-0.5 rounded-full border border-emerald-200">
              {summary.inbox_safety_percentage}% Safe Mailbox
            </span>
          </div>

          <div className="space-y-3 text-xs">
            {/* Safe bar */}
            <div className="space-y-1">
              <div className="flex justify-between font-semibold">
                <span className="text-slate-700">Verified Authentic Messages</span>
                <span className="text-emerald-600 font-bold">{summary.safe_count}</span>
              </div>
              <div className="w-full h-2 rounded-full bg-slate-100 overflow-hidden">
                <div
                  className="h-full bg-emerald-500 rounded-full transition-all"
                  style={{ width: `${summary.total_analyzed > 0 ? (summary.safe_count / summary.total_analyzed) * 100 : 100}%` }}
                />
              </div>
            </div>

            {/* Suspicious bar */}
            <div className="space-y-1">
              <div className="flex justify-between font-semibold">
                <span className="text-slate-700">Suspicious Caution Flags</span>
                <span className="text-amber-600 font-bold">{summary.suspicious_count}</span>
              </div>
              <div className="w-full h-2 rounded-full bg-slate-100 overflow-hidden">
                <div
                  className="h-full bg-amber-500 rounded-full transition-all"
                  style={{ width: `${summary.total_analyzed > 0 ? (summary.suspicious_count / summary.total_analyzed) * 100 : 0}%` }}
                />
              </div>
            </div>

            {/* Phishing bar */}
            <div className="space-y-1">
              <div className="flex justify-between font-semibold">
                <span className="text-slate-700">Deceptive Phishing Attacks</span>
                <span className="text-red-600 font-bold">{summary.phishing_count}</span>
              </div>
              <div className="w-full h-2 rounded-full bg-slate-100 overflow-hidden">
                <div
                  className="h-full bg-red-500 rounded-full transition-all"
                  style={{ width: `${summary.total_analyzed > 0 ? (summary.phishing_count / summary.total_analyzed) * 100 : 0}%` }}
                />
              </div>
            </div>
          </div>
        </div>

        {/* Top Targeted Brands Card */}
        <div className="bg-white p-6 rounded-2xl border border-slate-200/90 shadow-2xs space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Common Brand Impersonation Lures</h3>
              <p className="text-xs text-slate-500">Brands most frequently copied by attackers</p>
            </div>
            <span className="text-xs font-semibold px-2.5 py-0.5 rounded-full bg-purple-50 text-purple-700 border border-purple-200">
              Pattern Scanner
            </span>
          </div>

          <div className="space-y-2.5 text-xs">
            {[
              { name: 'PayPal / Payment Notices', count: 4, tag: 'Fake Receipts', desc: 'Urgent invoices urging you to cancel fake transactions' },
              { name: 'Microsoft 365 / IT Helpdesk', count: 3, tag: 'Password Reset', desc: 'Fake password expiry or MFA confirmation requests' },
              { name: 'Google Workspace / Drive', count: 2, tag: 'Document Sharing', desc: 'Deceptive shared folder links asking for logins' },
              { name: 'Amazon / Delivery Tracking', count: 1, tag: 'Shipping Delay', desc: 'Fake package delivery notifications with phishing links' }
            ].map((b, idx) => (
              <div
                key={idx}
                className="p-3 bg-slate-50/80 rounded-xl border border-slate-200/80 flex items-center justify-between"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-slate-900">{b.name}</span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-50 text-purple-700 border border-purple-200">
                      {b.tag}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 mt-0.5">{b.desc}</p>
                </div>
                <span className="text-xs font-mono font-bold text-slate-700 bg-white px-2 py-1 rounded-md border border-slate-200">
                  {b.count} caught
                </span>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* 4. Support & Guidance Card */}
      <div className="bg-blue-50/60 border border-blue-200/80 rounded-3xl p-6 shadow-2xs flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div className="flex items-start gap-3.5">
          <div className="p-3 rounded-2xl bg-blue-600 text-white shrink-0 shadow-xs">
            <LifeBuoy className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-blue-950">
              Need Help with a Suspicious Message?
            </h3>
            <p className="text-xs text-slate-600 max-w-xl leading-relaxed">
              Our integrated <strong>Email Safety Assistant</strong> is available inside every email reading view to answer questions, explain why an email was flagged, and guide you on next steps.
            </p>
          </div>
        </div>

        <button
          onClick={() => onSelectEmail('')}
          className="px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white font-bold text-xs shadow-xs transition cursor-pointer whitespace-nowrap"
        >
          Return to Inbox
        </button>
      </div>

    </div>
  );
};
