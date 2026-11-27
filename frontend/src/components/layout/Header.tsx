import React, { useState, useEffect } from 'react';
import { Search, ShieldCheck, Sparkles, LogOut, ChevronDown, User as UserIcon, X, Cpu, PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

interface Props {
  searchQuery: string;
  onSearchChange: (q: string) => void;
  activeView: string;
  onNavigate: (view: string) => void;
  onOpenSimulator: () => void;
  isSidebarOpen?: boolean;
  onToggleSidebar?: () => void;
}

export const Header: React.FC<Props> = ({
  searchQuery,
  onSearchChange,
  activeView,
  onNavigate,
  onOpenSimulator,
  isSidebarOpen = true,
  onToggleSidebar,
}) => {
  const { user, logout } = useAuth();
  const [showDropdown, setShowDropdown] = useState(false);

  const userName = user?.name || (user?.email ? user.email.split('@')[0] : 'Security Analyst');
  const userEmail = user?.email || 'Authenticated';
  const userInitials = (userName ? userName[0] : 'U').toUpperCase();

  // Keyboard shortcut listener (/ or Ctrl+K for search)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        const input = document.getElementById('global-search-input');
        input?.focus();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleLogout = async () => {
    setShowDropdown(false);
    await logout();
  };

  return (
    <header className="h-16 bg-[#FBFBFD]/85 backdrop-blur-2xl border-b border-slate-200/70 px-4 sm:px-6 flex items-center justify-between shrink-0 z-20">
      {/* Left: Sidebar Toggle + Brand Identifier */}
      <div className="flex items-center gap-2.5 shrink-0">
        {onToggleSidebar && (
          <button
            type="button"
            onClick={onToggleSidebar}
            title={isSidebarOpen ? 'Hide sidebar' : 'Show sidebar'}
            aria-label={isSidebarOpen ? 'Hide sidebar' : 'Show sidebar'}
            className="p-2 rounded-xl text-slate-500 hover:text-slate-950 hover:bg-slate-100 transition cursor-pointer"
          >
            {isSidebarOpen ? (
              <PanelLeftClose className="w-4 h-4" />
            ) : (
              <PanelLeftOpen className="w-4 h-4" />
            )}
          </button>
        )}

        <div
          onClick={() => onNavigate('inbox')}
          className="flex items-center gap-2.5 cursor-pointer select-none group"
        >
        <div className="w-9 h-9 rounded-2xl bg-slate-950 text-white flex items-center justify-center shadow-xs group-hover:bg-blue-600 transition duration-200">
          <ShieldCheck className="w-5 h-5 text-white" />
        </div>
          <div>
            <h1 className="font-extrabold text-sm sm:text-base text-slate-950 tracking-tight leading-none">
              GuardMail
            </h1>
            <span className="text-[10px] text-slate-500 font-medium tracking-wide block mt-0.5">
              Protected Mailbox
            </span>
          </div>
        </div>
      </div>

      {/* Center Search Bar */}
      <div className="flex-1 max-w-xl mx-4 sm:mx-8">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-4 top-2.5" />
          <input
            id="global-search-input"
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search emails, senders, or keywords... (⌘K)"
            className="w-full bg-slate-100/90 hover:bg-slate-100 focus:bg-white text-slate-900 placeholder-slate-400 text-xs rounded-full pl-10 pr-9 py-2 transition focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 border border-slate-200/70 font-medium"
          />
          {searchQuery ? (
            <button
              onClick={() => onSearchChange('')}
              className="absolute right-3 top-2.5 text-slate-400 hover:text-slate-600 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          ) : (
            <kbd className="hidden sm:inline-block absolute right-3 top-2 text-[10px] font-mono text-slate-400 bg-slate-200/60 px-1.5 py-0.5 rounded border border-slate-300">
              /
            </kbd>
          )}
        </div>
      </div>

      {/* Right User & Account Area */}
      <div className="flex items-center gap-2.5 shrink-0">
        {/* Quick Live Threat Lab shortcut */}
        <button
          onClick={() => onNavigate('analyzer')}
          className={`hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold transition cursor-pointer border ${
            activeView === 'analyzer'
              ? 'bg-slate-900 text-white border-slate-900 shadow-xs'
              : 'bg-slate-100/80 hover:bg-slate-200/80 text-slate-700 border-slate-200/80'
          }`}
        >
          <Cpu className={`w-3.5 h-3.5 ${activeView === 'analyzer' ? 'text-cyan-300' : 'text-blue-600'}`} />
          <span>Threat Lab</span>
        </button>

        {/* Connection status badge */}
        <div
          title={
            user?.is_gmail_connected
              ? 'Your live Gmail mailbox is connected and actively protected'
              : 'Demo SOC workspace active'
          }
          className={`hidden md:flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold select-none shadow-2xs border ${
            user?.is_gmail_connected
              ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
              : 'bg-blue-50 text-blue-800 border-blue-200'
          }`}
        >
          <span
            className={`w-2 h-2 rounded-full animate-pulse ${
              user?.is_gmail_connected ? 'bg-emerald-500' : 'bg-blue-500'
            }`}
          />
          <span>{user?.is_gmail_connected ? 'Live Gmail' : 'Demo Mode'}</span>
        </div>

        {/* User Profile Menu */}
        <div className="relative">
          <button
            onClick={() => setShowDropdown(!showDropdown)}
            className="flex items-center gap-2 pl-2 border-l border-slate-200 hover:bg-slate-50 p-1.5 rounded-xl transition cursor-pointer"
          >
            {user?.avatar_url ? (
              <img
                src={user.avatar_url}
                alt={userName}
                className="w-8 h-8 rounded-full border border-slate-200 object-cover shrink-0 shadow-2xs"
              />
            ) : (
              <div className="w-8 h-8 rounded-full bg-slate-900 text-white flex items-center justify-center font-bold text-xs shadow-2xs">
                {userInitials}
              </div>
            )}
            <div className="text-left hidden lg:block">
              <div className="font-bold text-xs text-slate-900 leading-tight truncate max-w-[130px]">
                {userName}
              </div>
              <div className="text-[10px] text-slate-400 truncate max-w-[130px]">
                {userEmail}
              </div>
            </div>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400 hidden lg:block" />
          </button>

          {/* User Popover Menu */}
          {showDropdown && (
            <div className="absolute right-0 mt-2 w-64 bg-white rounded-2xl shadow-2xl border border-slate-100 py-2 z-50 text-xs animate-in fade-in slide-in-from-top-2 duration-150">
              <div className="px-4 py-2.5 border-b border-slate-100 bg-slate-50/50 rounded-t-2xl">
                <p className="font-bold text-slate-900 truncate">{userName}</p>
                <p className="text-[11px] text-slate-500 truncate">{userEmail}</p>
              </div>

              <div className="py-1">
                <button
                  onClick={() => {
                    setShowDropdown(false);
                    onNavigate('settings');
                  }}
                  className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center gap-2 cursor-pointer font-medium"
                >
                  <UserIcon className="w-3.5 h-3.5 text-slate-400" />
                  <span>Account & Preferences</span>
                </button>

                <button
                  onClick={() => {
                    setShowDropdown(false);
                    onOpenSimulator();
                  }}
                  className="w-full text-left px-4 py-2 text-slate-700 hover:bg-slate-50 flex items-center gap-2 cursor-pointer font-medium"
                >
                  <Sparkles className="w-3.5 h-3.5 text-blue-500" />
                  <span>Test Sample Scam Email</span>
                </button>
              </div>

              <div className="border-t border-slate-100 pt-1">
                <button
                  onClick={handleLogout}
                  className="w-full text-left px-4 py-2 text-red-600 hover:bg-red-50 flex items-center gap-2 cursor-pointer font-semibold transition"
                >
                  <LogOut className="w-3.5 h-3.5 text-red-500" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
