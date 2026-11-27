import React, { useState, useEffect } from 'react';
import {
  Inbox,
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  BarChart2,
  Settings,
  Database,
  RefreshCw,
  LogOut,
  Cpu,
  History,
  PanelLeftClose
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { api } from '../../services/api';

interface Props {
  activeView: string;
  onNavigate: (view: string) => void;
  activeCategory: string;
  onCategoryChange: (category: string) => void;
  onOpenSimulator: () => void;
  onSync: () => void;
  isSyncing: boolean;
  onClose?: () => void;
}

export const Sidebar: React.FC<Props> = ({
  activeView,
  onNavigate,
  activeCategory,
  onCategoryChange,
  onOpenSimulator,
  onSync,
  isSyncing,
  onClose,
}) => {
  const { logout } = useAuth();
  const [counts, setCounts] = useState<{ total: number; safe: number; suspicious: number; phishing: number }>({
    total: 0,
    safe: 0,
    suspicious: 0,
    phishing: 0,
  });

  // Fetch summary counts for folder pills
  useEffect(() => {
    api.getDashboardStats('all')
      .then((data) => {
        const fc = data?.folder_counts || data?.summary;
        if (fc) {
          setCounts({
            total: fc.total ?? fc.total_analyzed ?? 0,
            safe: fc.safe ?? fc.safe_count ?? 0,
            suspicious: fc.suspicious ?? fc.suspicious_count ?? 0,
            phishing: fc.phishing ?? fc.phishing_count ?? 0,
          });
        }
      })
      .catch(() => {});
  }, [isSyncing, activeCategory]);

  const inboxFolders = [
    {
      id: 'all',
      label: 'All Mailbox',
      icon: Inbox,
      category: 'all',
      color: 'text-blue-600',
      count: counts.total,
      badgeColor: 'bg-slate-100 text-slate-700',
      tip: 'View all incoming emails'
    },
    {
      id: 'safe',
      label: 'Verified Safe',
      icon: ShieldCheck,
      category: 'safe',
      color: 'text-emerald-600',
      count: counts.safe,
      badgeColor: 'bg-emerald-50 text-emerald-700 border border-emerald-200/60',
      tip: 'Emails verified genuine from official senders'
    },
    {
      id: 'suspicious',
      label: 'Needs Review',
      icon: AlertTriangle,
      category: 'suspicious',
      color: 'text-amber-500',
      count: counts.suspicious,
      badgeColor: 'bg-amber-50 text-amber-800 border border-amber-200/60',
      tip: 'Emails with warning markers requiring user caution'
    },
    {
      id: 'phishing',
      label: 'Phishing Threats',
      icon: ShieldAlert,
      category: 'phishing',
      color: 'text-red-500',
      count: counts.phishing,
      badgeColor: 'bg-red-50 text-red-700 border border-red-200/60',
      tip: 'Dangerous emails attempting credential theft or brand impersonation'
    },
  ];

  return (
    <aside className="w-60 bg-white/80 backdrop-blur-xl p-4 flex flex-col justify-between shrink-0 h-full select-none border-r border-slate-200/80 overflow-y-auto">
      <div className="space-y-6">
        
        {/* INBOX FOLDERS */}
        <div className="space-y-2">
          <div className="px-2 flex items-center justify-between">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
              Folders
            </span>
            {onClose && (
              <button
                type="button"
                onClick={onClose}
                title="Close sidebar"
                aria-label="Close sidebar"
                className="p-1 rounded-lg text-slate-400 hover:text-slate-800 hover:bg-slate-100 transition cursor-pointer"
              >
                <PanelLeftClose className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
          <div className="space-y-1">
            {inboxFolders.map((item) => {
              const Icon = item.icon;
              const isSelected = activeView === 'inbox' && activeCategory === item.category;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    onNavigate('inbox');
                    onCategoryChange(item.category);
                  }}
                  title={item.tip}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                    isSelected
                      ? 'bg-slate-900 text-white font-bold shadow-xs'
                      : 'text-slate-700 hover:text-slate-950 hover:bg-slate-100/80'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`w-4 h-4 shrink-0 ${isSelected ? 'text-white' : item.color}`} />
                    <span className="truncate">{item.label}</span>
                  </div>
                  {item.count > 0 && (
                    <span
                      className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                        isSelected
                          ? 'bg-white/20 text-white'
                          : item.badgeColor
                      }`}
                    >
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* NAVIGATION LINKS */}
        <div className="pt-2 border-t border-slate-100 space-y-1">
          <div className="px-2 pb-1">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
              Security Suite
            </span>
          </div>

          <button
            onClick={() => onNavigate('dashboard')}
            className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
              activeView === 'dashboard'
                ? 'bg-slate-900 text-white font-bold shadow-xs'
                : 'text-slate-700 hover:text-slate-950 hover:bg-slate-100/80'
            }`}
          >
            <BarChart2 className={`w-4 h-4 shrink-0 ${activeView === 'dashboard' ? 'text-white' : 'text-slate-500'}`} />
            <span>Threat &amp; Safety Report</span>
          </button>

          <button
            onClick={() => onNavigate('analyzer')}
            className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
              activeView === 'analyzer'
                ? 'bg-slate-900 text-white font-bold shadow-xs'
                : 'text-slate-700 hover:text-slate-950 hover:bg-slate-100/80'
            }`}
          >
            <Cpu className={`w-4 h-4 shrink-0 ${activeView === 'analyzer' ? 'text-cyan-300' : 'text-blue-600'}`} />
            <span>Live Threat Lab</span>
          </button>

          <button
            onClick={() => onNavigate('threat-intel')}
            className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
              activeView === 'threat-intel'
                ? 'bg-slate-900 text-white font-bold shadow-xs'
                : 'text-slate-700 hover:text-slate-950 hover:bg-slate-100/80'
            }`}
          >
            <Database className={`w-4 h-4 shrink-0 ${activeView === 'threat-intel' ? 'text-emerald-300' : 'text-emerald-600'}`} />
            <span>Threat Intel RAG</span>
          </button>

          <button
            onClick={() => onNavigate('settings')}
            className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
              activeView === 'settings'
                ? 'bg-slate-900 text-white font-bold shadow-xs'
                : 'text-slate-700 hover:text-slate-950 hover:bg-slate-100/80'
            }`}
          >
            <Settings className={`w-4 h-4 shrink-0 ${activeView === 'settings' ? 'text-white' : 'text-slate-500'}`} />
            <span>Settings &amp; Preferences</span>
          </button>
        </div>

      </div>

      {/* Footer Status & Sync Toolbar */}
      <div className="space-y-3 pt-3 border-t border-slate-200/80">
        {/* Protection Status Card */}
        <div className="p-3.5 bg-slate-50/80 backdrop-blur-md rounded-2xl border border-slate-200/80 shadow-2xs space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
              </span>
              <span className="text-xs font-bold text-slate-900">Protected</span>
            </div>
            <span className="text-[10px] font-medium text-emerald-700 bg-emerald-100/80 px-2 py-0.5 rounded-full">
              Active
            </span>
          </div>

          <p className="text-[11px] text-slate-500 leading-snug">
            All incoming emails are automatically checked for scams & fake senders.
          </p>

          <button
            onClick={onSync}
            disabled={isSyncing}
            className="w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold rounded-xl shadow-xs transition disabled:opacity-50 cursor-pointer active:scale-98"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isSyncing ? 'animate-spin text-cyan-400' : 'text-white'}`} />
            <span>{isSyncing ? 'Checking for new mail...' : 'Sync Mailbox'}</span>
          </button>
        </div>

        {/* Legal Links */}
        <div className="flex items-center justify-between px-2 text-[11px] text-slate-400">
          <button
            onClick={() => onNavigate('privacy')}
            className={`hover:text-blue-600 transition cursor-pointer ${activeView === 'privacy' ? 'text-blue-600 font-bold' : ''}`}
          >
            Privacy
          </button>
          <span>•</span>
          <button
            onClick={() => onNavigate('terms')}
            className={`hover:text-blue-600 transition cursor-pointer ${activeView === 'terms' ? 'text-blue-600 font-bold' : ''}`}
          >
            Terms
          </button>
        </div>

        {/* Quick Log Out */}
        <button
          onClick={() => logout()}
          className="w-full flex items-center justify-center gap-1.5 py-1.5 text-slate-500 hover:text-red-600 hover:bg-red-50/80 rounded-xl text-xs font-medium transition cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5 text-slate-400" />
          <span>Sign Out</span>
        </button>
      </div>
    </aside>
  );
};
