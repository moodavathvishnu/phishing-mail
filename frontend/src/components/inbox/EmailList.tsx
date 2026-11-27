import React from 'react';
import { Mail, ShieldCheck, AlertTriangle, ShieldAlert, RefreshCw } from 'lucide-react';
import { EmailListItem } from '../../types/email';
import { EmailRow } from './EmailRow';

interface Props {
  emails: EmailListItem[];
  totalCount?: number;
  selectedEmailId: string | null;
  onSelectEmailId: (id: string) => void;
  isLoading: boolean;
  isSyncing?: boolean;
  isLoadingMore?: boolean;
  liveSyncText?: string | null;
  loadError?: string | null;
  onRetry?: () => void;
  onLoadMore?: () => void;
  onRefresh: () => void;
  activeCategory: string;
  onCategoryChange: (cat: string) => void;
  folderCounts?: { total: number; safe: number; suspicious: number; phishing: number };
}

export const EmailList: React.FC<Props> = ({
  emails,
  totalCount,
  selectedEmailId,
  onSelectEmailId,
  isLoading,
  isSyncing = false,
  isLoadingMore = false,
  liveSyncText = null,
  loadError = null,
  onRetry,
  onLoadMore,
  onRefresh,
  activeCategory,
  onCategoryChange,
  folderCounts,
}) => {
  const getTabCount = (tabId: string) => {
    if (!folderCounts) return emails.length;
    if (tabId === 'all') return folderCounts.total;
    if (tabId === 'safe') return folderCounts.safe;
    if (tabId === 'suspicious') return folderCounts.suspicious;
    if (tabId === 'phishing') return folderCounts.phishing;
    return 0;
  };

  const tabs = [
    { id: 'all', label: 'All Mailbox', icon: Mail, color: 'text-slate-600', badgeColor: 'bg-slate-100 text-slate-700' },
    { id: 'safe', label: 'Verified Safe', icon: ShieldCheck, color: 'text-emerald-600', badgeColor: 'bg-emerald-50 text-emerald-700' },
    { id: 'suspicious', label: 'Needs Review', icon: AlertTriangle, color: 'text-amber-500', badgeColor: 'bg-amber-50 text-amber-800' },
    { id: 'phishing', label: 'Phishing Threats', icon: ShieldAlert, color: 'text-red-500', badgeColor: 'bg-red-50 text-red-700' },
  ];

  return (
    <div className="h-full bg-white/95 backdrop-blur-2xl rounded-[24px] border border-slate-200/80 shadow-[0_8px_30px_rgba(15,23,42,0.04)] flex flex-col overflow-hidden">
      {/* Top Filter Tabs Bar */}
      <div className="px-4 sm:px-5 py-3 border-b border-slate-100 flex items-center justify-between bg-white/80 shrink-0 gap-2">
        {/* Category Tabs */}
        <div className="flex items-center gap-1.5 overflow-x-auto">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeCategory === tab.id;
            const count = getTabCount(tab.id);
            return (
              <button
                key={tab.id}
                onClick={() => onCategoryChange(tab.id)}
                className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold transition cursor-pointer whitespace-nowrap ${
                  isActive
                    ? 'bg-slate-950 text-white font-bold shadow-xs'
                    : 'text-slate-600 hover:text-slate-950 hover:bg-slate-100/90'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-cyan-300' : tab.color}`} />
                <span>{tab.label}</span>
                {count > 0 && (
                  <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded-full font-bold ${
                    isActive ? 'bg-white/20 text-white' : tab.badgeColor
                  }`}>
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Sync Inbox Button */}
        <button
          onClick={onRefresh}
          disabled={isSyncing}
          className="flex items-center gap-1.5 text-xs font-semibold text-blue-600 hover:text-blue-700 px-3 py-1.5 rounded-xl hover:bg-blue-50 transition disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isSyncing ? 'animate-spin' : ''}`} />
          <span>{isSyncing ? 'Syncing...' : 'Sync Inbox'}</span>
        </button>
      </div>

      {/* Loading state */}
      {isLoading && emails.length === 0 && !loadError && (
        <div className="flex-1 flex flex-col items-center justify-center p-8">
          <RefreshCw className="w-8 h-8 text-blue-600 animate-spin mb-3" />
          <p className="text-xs font-semibold text-slate-600">Loading secure mailbox...</p>
          <p className="text-[11px] text-slate-400 mt-1">Fetching analyzed messages from local security store</p>
        </div>
      )}

      {/* Error / Timeout state with instant Retry */}
      {loadError && emails.length === 0 && (
        <div className="flex-1 flex flex-col items-center justify-center p-8 text-center space-y-3">
          <div className="w-12 h-12 rounded-2xl bg-red-50 flex items-center justify-center text-red-500 border border-red-200 shadow-2xs">
            <AlertTriangle className="w-6 h-6" />
          </div>
          <div>
            <h4 className="text-sm font-bold text-slate-800">Unable to load mailbox right now</h4>
            <p className="text-xs text-slate-500 mt-1 max-w-sm">{loadError}</p>
          </div>
          <button
            onClick={onRetry || onRefresh}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-bold transition shadow-xs cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry Loading Mailbox</span>
          </button>
        </div>
      )}

      {/* Empty state */}
      {!isLoading && !loadError && emails.length === 0 && (
        <div className="flex-1 flex flex-col items-center justify-center p-8 text-center space-y-3">
          <div className="w-12 h-12 rounded-2xl bg-slate-50 flex items-center justify-center text-slate-400 border border-slate-200 shadow-2xs">
            <Mail className="w-6 h-6" />
          </div>
          <div>
            <h4 className="text-sm font-bold text-slate-800">No emails in this folder</h4>
            <p className="text-xs text-slate-400 mt-0.5 max-w-xs">
              Sync your connected Gmail inbox or test sample attacks in the Threat Lab simulator.
            </p>
          </div>
          <div className="pt-2 flex items-center gap-2.5">
            <button
              onClick={onRefresh}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-bold transition shadow-xs cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Sync Gmail</span>
            </button>
          </div>
        </div>
      )}

      {/* Rows scroll list */}
      {emails.length > 0 && (
        <div className="flex-1 overflow-y-auto divide-y divide-gray-50">
          {emails.map((email) => (
            <EmailRow
              key={email.id}
              email={email}
              isSelected={email.id === selectedEmailId}
              onSelect={onSelectEmailId}
            />
          ))}
          {typeof totalCount === 'number' && emails.length < totalCount && onLoadMore && (
            <div className="p-4 flex items-center justify-center bg-slate-50/60">
              <button
                onClick={onLoadMore}
                disabled={isLoadingMore}
                className="inline-flex items-center gap-2 px-4 py-2 bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 rounded-xl text-xs font-bold shadow-2xs transition cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoadingMore ? 'animate-spin' : ''}`} />
                <span>
                  {isLoadingMore
                    ? 'Loading more emails...'
                    : `Load more emails (${emails.length} of ${totalCount} shown)`}
                </span>
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
