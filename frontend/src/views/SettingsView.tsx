import React, { useState, useEffect } from 'react';
import { useAuth } from '../context/AuthContext';
import { usePreferences } from '../context/PreferencesContext';
import {
  Key,
  Shield,
  CheckCircle2,
  Lock,
  LogOut,
  Sliders,
  AlertCircle,
  Bell,
  Eye,
  EyeOff,
  Check,
  RotateCcw,
  Sparkles
} from 'lucide-react';

interface Props {
  onNavigate?: (view: string) => void;
}

export const SettingsView: React.FC<Props> = ({ onNavigate }) => {
  const { user, loginWithGoogle, devLogin, logout, isLoading } = useAuth();
  const { preferences, updatePreferences, resetPreferences } = usePreferences();

  // Local draft state initialized from persistent preferences
  const [protectionLevel, setProtectionLevel] = useState(preferences.protectionLevel);
  const [highlightLinks, setHighlightLinks] = useState(preferences.highlightLinks);
  const [warnLookalikeSenders, setWarnLookalikeSenders] = useState(preferences.warnLookalikeSenders);
  const [showSafeBadges, setShowSafeBadges] = useState(preferences.showSafeBadges);
  const [hideRiskScores, setHideRiskScores] = useState(preferences.hideRiskScores);
  const [hideRiskWarnings, setHideRiskWarnings] = useState(preferences.hideRiskWarnings);
  const [hideSafetyDetailsByDefault, setHideSafetyDetailsByDefault] = useState(preferences.hideSafetyDetailsByDefault);

  const [savedSuccess, setSavedSuccess] = useState(false);

  // Sync state if context updates externally
  useEffect(() => {
    setProtectionLevel(preferences.protectionLevel);
    setHighlightLinks(preferences.highlightLinks);
    setWarnLookalikeSenders(preferences.warnLookalikeSenders);
    setShowSafeBadges(preferences.showSafeBadges);
    setHideRiskScores(preferences.hideRiskScores);
    setHideRiskWarnings(preferences.hideRiskWarnings);
    setHideSafetyDetailsByDefault(preferences.hideSafetyDetailsByDefault);
  }, [preferences]);

  const handleSavePreferences = () => {
    updatePreferences({
      protectionLevel,
      highlightLinks,
      warnLookalikeSenders,
      showSafeBadges,
      hideRiskScores,
      hideRiskWarnings,
      hideSafetyDetailsByDefault,
    });
    setSavedSuccess(true);
    setTimeout(() => setSavedSuccess(false), 2500);
  };

  const handleResetDefaults = () => {
    resetPreferences();
    setSavedSuccess(true);
    setTimeout(() => setSavedSuccess(false), 2500);
  };

  return (
    <div className="h-full overflow-y-auto max-w-4xl space-y-6 pr-2">
      {/* Top Header */}
      <div className="space-y-1">
        <h2 className="text-xl sm:text-2xl font-extrabold text-slate-900 tracking-tight">
          Settings & Preferences
        </h2>
        <p className="text-xs text-slate-500">
          Manage your connected Google account, email protection rules, and privacy options.
        </p>
      </div>

      {/* 1. Google Account Connection Card */}
      <div className="p-6 rounded-2xl bg-white border border-slate-200/90 shadow-2xs space-y-5">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3.5">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-slate-100 text-slate-700">
              <Key className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900">Google Mailbox Connection</h3>
              <p className="text-xs text-slate-500">Connected account and sync status</p>
            </div>
          </div>

          {user?.is_gmail_connected ? (
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-300">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> Connected
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1 rounded-full bg-amber-50 text-amber-800 border border-amber-300">
              <AlertCircle className="w-3.5 h-3.5 text-amber-600" /> Authorization Required
            </span>
          )}
        </div>

        <div className="space-y-4 text-xs text-slate-700 leading-relaxed">
          <p>
            Your mailbox connects using Google's official read-only sign-in. Your emails are checked for scams privately on your machine and are never sold or stored on external servers.
          </p>

          {/* Account Details Box */}
          <div className="p-4 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2.5 text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 pb-2 border-b border-slate-200/60">
              <span className="text-slate-500 font-medium">Logged-in User:</span>
              <span className="font-bold text-slate-900">{user?.name || 'Workspace User'} ({user?.email || 'user@example.com'})</span>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 pb-2 border-b border-slate-200/60">
              <span className="text-slate-500 font-medium">Connection Security:</span>
              <span className="text-emerald-700 font-semibold flex items-center gap-1">
                <Lock className="w-3.5 h-3.5" /> Read-Only OAuth 2.0 (End-to-End Encrypted)
              </span>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
              <span className="text-slate-500 font-medium">Mailbox Protection:</span>
              <span className="text-slate-800 font-semibold">Active & Watching for Scams</span>
            </div>
          </div>
        </div>

        {/* Action Toolbar */}
        <div className="pt-2 flex flex-wrap items-center gap-3">
          <button
            onClick={() => loginWithGoogle(false)}
            disabled={isLoading}
            className="inline-flex items-center gap-2 py-2.5 px-4 bg-slate-900 hover:bg-slate-800 text-white font-bold text-xs rounded-xl shadow-xs transition cursor-pointer disabled:opacity-50 active:scale-98"
          >
            <Key className="w-4 h-4 text-cyan-300" />
            <span>{user?.is_gmail_connected ? 'Fast Google Reconnect' : 'Connect Google Account (Fast)'}</span>
          </button>

          <button
            onClick={() => loginWithGoogle(true)}
            disabled={isLoading}
            title="Forces Google to re-show all permission check-boxes if permissions were previously missed"
            className="inline-flex items-center gap-2 py-2.5 px-3.5 bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold text-xs rounded-xl transition cursor-pointer disabled:opacity-50"
          >
            <span>Grant All Permissions</span>
          </button>

          <button
            onClick={() => devLogin()}
            disabled={isLoading}
            className="inline-flex items-center gap-2 py-2.5 px-3.5 bg-blue-50 hover:bg-blue-100 text-blue-700 font-bold text-xs rounded-xl border border-blue-200 transition cursor-pointer disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4 text-blue-600" />
            <span>Instant Demo Mode</span>
          </button>

          <button
            onClick={() => logout()}
            disabled={isLoading}
            className="inline-flex items-center gap-2 py-2.5 px-4 bg-red-50 hover:bg-red-100 text-red-600 font-bold text-xs rounded-xl border border-red-200 transition cursor-pointer disabled:opacity-50 ml-auto"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out</span>
          </button>
        </div>
      </div>

      {/* 2. Protection Mode */}
      <div className="p-6 rounded-2xl bg-white border border-slate-200/90 shadow-2xs space-y-4">
        <div className="flex items-center gap-3 border-b border-slate-100 pb-3">
          <div className="p-2.5 rounded-xl bg-blue-50 text-blue-600 border border-blue-100">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-900">Protection Mode</h3>
            <p className="text-xs text-slate-500">Select how strictly incoming emails should be filtered</p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 pt-1">
          {/* Standard */}
          <div
            onClick={() => setProtectionLevel('standard')}
            className={`p-4 rounded-xl border-2 transition cursor-pointer flex flex-col justify-between space-y-2 ${
              protectionLevel === 'standard'
                ? 'border-slate-900 bg-slate-50/80 shadow-xs'
                : 'border-slate-200 bg-white hover:border-slate-300'
            }`}
          >
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-bold text-slate-900">Standard Protection</span>
                {protectionLevel === 'standard' && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-900 text-white">Active</span>
                )}
              </div>
              <p className="text-[11px] text-slate-500 leading-relaxed">
                Balanced detection. Automatically flags dangerous links, fake invoices, and phishing attempts while ensuring legitimate newsletters and receipts reach your inbox.
              </p>
            </div>
            <span className="text-[10px] font-semibold text-blue-600">Recommended for daily email</span>
          </div>

          {/* Enhanced */}
          <div
            onClick={() => setProtectionLevel('enhanced')}
            className={`p-4 rounded-xl border-2 transition cursor-pointer flex flex-col justify-between space-y-2 ${
              protectionLevel === 'enhanced'
                ? 'border-slate-900 bg-slate-50/80 shadow-xs'
                : 'border-slate-200 bg-white hover:border-slate-300'
            }`}
          >
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-bold text-slate-900">Strict Protection</span>
                {protectionLevel === 'enhanced' && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-900 text-white">Active</span>
                )}
              </div>
              <p className="text-[11px] text-slate-500 leading-relaxed">
                Maximum caution. Flags any email with brand lookalike domains, unverified senders, or urgent payment requests for manual review.
              </p>
            </div>
            <span className="text-[10px] font-semibold text-slate-400">Best for finance & executives</span>
          </div>
        </div>
      </div>

      {/* 3. Safety Preferences Switches */}
      <div className="p-6 rounded-2xl bg-white border border-slate-200/90 shadow-2xs space-y-4">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-purple-50 text-purple-600 border border-purple-100">
              <Sliders className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900">Email Safety & Risk Display Preferences</h3>
              <p className="text-xs text-slate-500">Customize how safety warnings and risk scores appear across your inbox and email viewer</p>
            </div>
          </div>
          <button
            onClick={handleResetDefaults}
            title="Reset to recommended defaults"
            className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-slate-500 hover:text-slate-800 px-2.5 py-1.5 rounded-lg hover:bg-slate-100 transition cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Defaults</span>
          </button>
        </div>

        <div className="space-y-3 pt-1">
          {/* Highlight Links */}
          <label className="flex items-center justify-between p-3.5 bg-slate-50 rounded-xl border border-slate-200/80 cursor-pointer hover:bg-slate-100/60 transition">
            <div className="pr-4">
              <span className="font-bold text-xs text-slate-900 block">Highlight Deceptive & Suspicious Links</span>
              <span className="text-[11px] text-slate-500">Safely inspects and highlights where links really lead before you click them.</span>
            </div>
            <input
              type="checkbox"
              checked={highlightLinks}
              onChange={(e) => setHighlightLinks(e.target.checked)}
              className="w-4 h-4 accent-slate-900 rounded cursor-pointer"
            />
          </label>

          {/* Warn Lookalike Senders */}
          <label className="flex items-center justify-between p-3.5 bg-slate-50 rounded-xl border border-slate-200/80 cursor-pointer hover:bg-slate-100/60 transition">
            <div className="pr-4">
              <span className="font-bold text-xs text-slate-900 block">Warn About Lookalike Senders</span>
              <span className="text-[11px] text-slate-500">Alerts you when an email claims to be a brand like PayPal or Microsoft from an unverified address.</span>
            </div>
            <input
              type="checkbox"
              checked={warnLookalikeSenders}
              onChange={(e) => setWarnLookalikeSenders(e.target.checked)}
              className="w-4 h-4 accent-slate-900 rounded cursor-pointer"
            />
          </label>

          {/* Show Safe Badges */}
          <label className="flex items-center justify-between p-3.5 bg-slate-50 rounded-xl border border-slate-200/80 cursor-pointer hover:bg-slate-100/60 transition">
            <div className="pr-4">
              <span className="font-bold text-xs text-slate-900 block">Show Verified Safe Badges</span>
              <span className="text-[11px] text-slate-500">Display subtle green verified badges on emails confirmed from trusted safe senders.</span>
            </div>
            <input
              type="checkbox"
              checked={showSafeBadges}
              onChange={(e) => setShowSafeBadges(e.target.checked)}
              className="w-4 h-4 accent-slate-900 rounded cursor-pointer"
            />
          </label>

          {/* Hide Risk Score Percentages */}
          <label className="flex items-center justify-between p-3.5 bg-slate-50 rounded-xl border border-slate-200/80 cursor-pointer hover:bg-slate-100/60 transition">
            <div className="pr-4">
              <div className="flex items-center gap-1.5">
                <EyeOff className="w-3.5 h-3.5 text-slate-500" />
                <span className="font-bold text-xs text-slate-900">Hide Risk Score Percentages</span>
              </div>
              <span className="text-[11px] text-slate-500">Hides numerical risk percentages (e.g. "85% Phishing Risk") in email list rows and viewer header badges.</span>
            </div>
            <input
              type="checkbox"
              checked={hideRiskScores}
              onChange={(e) => setHideRiskScores(e.target.checked)}
              className="w-4 h-4 accent-slate-900 rounded cursor-pointer"
            />
          </label>

          {/* Hide Security Warning Banners */}
          <label className="flex items-center justify-between p-3.5 bg-slate-50 rounded-xl border border-slate-200/80 cursor-pointer hover:bg-slate-100/60 transition">
            <div className="pr-4">
              <div className="flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-slate-500" />
                <span className="font-bold text-xs text-slate-900">Hide Prominent Security Warning Banners</span>
              </div>
              <span className="text-[11px] text-slate-500">Suppresses large colored warning banners at the top of the email body for a cleaner, distraction-free reading experience.</span>
            </div>
            <input
              type="checkbox"
              checked={hideRiskWarnings}
              onChange={(e) => setHideRiskWarnings(e.target.checked)}
              className="w-4 h-4 accent-slate-900 rounded cursor-pointer"
            />
          </label>

          {/* Collapse Safety Drawer by Default */}
          <label className="flex items-center justify-between p-3.5 bg-slate-50 rounded-xl border border-slate-200/80 cursor-pointer hover:bg-slate-100/60 transition">
            <div className="pr-4">
              <div className="flex items-center gap-1.5">
                <Sliders className="w-3.5 h-3.5 text-slate-500" />
                <span className="font-bold text-xs text-slate-900">Keep AI Safety Details Collapsed</span>
              </div>
              <span className="text-[11px] text-slate-500">Starts with the technical AI scan explanation panel closed when opening emails.</span>
            </div>
            <input
              type="checkbox"
              checked={hideSafetyDetailsByDefault}
              onChange={(e) => setHideSafetyDetailsByDefault(e.target.checked)}
              className="w-4 h-4 accent-slate-900 rounded cursor-pointer"
            />
          </label>
        </div>

        <div className="pt-2 flex items-center gap-3">
          <button
            onClick={handleSavePreferences}
            className="px-5 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-white font-bold text-xs shadow-xs transition cursor-pointer flex items-center gap-2"
          >
            {savedSuccess ? (
              <>
                <Check className="w-4 h-4 text-emerald-400" />
                <span>Preferences Saved!</span>
              </>
            ) : (
              <>
                <Sparkles className="w-4 h-4 text-amber-300" />
                <span>Save Preferences</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* 4. Privacy & Data Handling */}
      <div className="p-6 rounded-2xl bg-white border border-slate-200/90 shadow-2xs space-y-3">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Privacy & Data Protection</h3>
            <p className="text-xs text-slate-500">Your privacy and data commitments</p>
          </div>
          <span className="text-[10px] font-semibold px-2.5 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
            Zero Data Sharing
          </span>
        </div>
        <p className="text-xs text-slate-600 leading-relaxed">
          GuardMail analyzes incoming email content strictly to protect you from fraudulent lures, malicious attachments, and imposter domains. Your emails are never stored remotely, never sold to advertisers, and never used to train public machine learning models.
        </p>
        <div className="flex items-center gap-3 pt-2">
          {onNavigate && (
            <>
              <button
                onClick={() => onNavigate('privacy')}
                className="px-3.5 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold text-xs transition cursor-pointer"
              >
                View Privacy Policy
              </button>
              <button
                onClick={() => onNavigate('terms')}
                className="px-3.5 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold text-xs transition cursor-pointer"
              >
                View Terms of Service
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
