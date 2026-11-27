import React, { useState, useEffect } from 'react';
import {
  ArrowLeft,
  RotateCw,
  Clock,
  Code,
  Trash2,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Eye,
  EyeOff
} from 'lucide-react';
import { EmailDetail } from '../../types/email';
import { SanitizedBody } from './SanitizedBody';
import { SecurityBadge } from '../inbox/SecurityBadge';
import { SecurityInspector } from '../security/SecurityInspector';
import { api } from '../../services/api';
import { usePreferences } from '../../context/PreferencesContext';

interface Props {
  email: EmailDetail;
  onDelete: (id: string) => void;
  onBack: () => void;
  onEmailUpdated?: (updated: EmailDetail) => void;
}

export const EmailViewer: React.FC<Props> = ({ email, onDelete, onBack, onEmailUpdated }) => {
  const { preferences, updatePreferences } = usePreferences();
  const [showHeaders, setShowHeaders] = useState(false);
  const [isRescanning, setIsRescanning] = useState(false);
  const [showInspector, setShowInspector] = useState(!preferences.hideSafetyDetailsByDefault);
  const [hideRiskBanner, setHideRiskBanner] = useState(preferences.hideRiskWarnings);
  const [drawerWidth, setDrawerWidth] = useState<number>(480);
  const [isResizing, setIsResizing] = useState(false);

  const handleMouseDown = (e: React.MouseEvent) => {
    e.preventDefault();
    setIsResizing(true);
  };

  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      if (!isResizing) return;
      // Calculate drawer width from right edge of window
      const newWidth = window.innerWidth - e.clientX - 20;
      if (newWidth >= 340 && newWidth <= 850) {
        setDrawerWidth(newWidth);
      }
    };

    const handleMouseUp = () => {
      setIsResizing(false);
    };

    if (isResizing) {
      window.addEventListener('mousemove', handleMouseMove);
      window.addEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = 'col-resize';
      document.body.style.userSelect = 'none';
    } else {
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    }

    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
  }, [isResizing]);

  const formattedDate = (dateStr: string) => {
    if (!dateStr) return '';
    try {
      const d = new Date(dateStr);
      return d.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        hour12: true,
      });
    } catch {
      return dateStr;
    }
  };

  const handleRescan = async () => {
    setIsRescanning(true);
    try {
      const updated = await api.reanalyzeEmail(email.id);
      if (onEmailUpdated) {
        onEmailUpdated(updated);
      }
    } catch (e) {
      console.error('Failed to rescan forensics', e);
    } finally {
      setIsRescanning(false);
    }
  };

  const senderInitial = (email.sender_name || email.sender_email || 'U')[0].toUpperCase();

  return (
    <div className="h-full bg-white rounded-2xl border border-gray-200 shadow-2xs flex flex-col overflow-hidden">
      {/* Top Action Header */}
      <div className="p-3 px-6 border-b border-gray-100 flex items-center justify-between bg-white shrink-0">
        {/* Back to Inbox Button */}
        <button
          onClick={onBack}
          className="flex items-center gap-1.5 text-xs font-semibold text-gray-700 hover:text-gray-900 bg-white hover:bg-gray-50 border border-gray-200/90 px-3.5 py-1.5 rounded-xl shadow-2xs transition cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4 text-gray-500" />
          <span>Back to Inbox</span>
        </button>

        {/* Right Side Actions: Re-check Safety + Hide Risk + Inspector Toggle + Verdict Badge */}
        <div className="flex items-center gap-2.5 sm:gap-3">
          <button
            onClick={handleRescan}
            disabled={isRescanning}
            title="Re-run all 10 security checks on this email"
            className="flex items-center gap-1.5 text-xs font-semibold text-blue-600 hover:text-blue-700 bg-white hover:bg-blue-50/60 border border-gray-200 px-3.5 py-1.5 rounded-xl shadow-2xs transition cursor-pointer disabled:opacity-50"
          >
            <RotateCw className={`w-3.5 h-3.5 text-blue-600 ${isRescanning ? 'animate-spin' : ''}`} />
            <span>{isRescanning ? 'Analyzing...' : 'Re-check Safety'}</span>
          </button>

          {/* Quick Risk Hide / Show Toggle Button */}
          <button
            onClick={() => setHideRiskBanner(!hideRiskBanner)}
            className={`flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-xl shadow-2xs transition cursor-pointer ${
              hideRiskBanner
                ? 'bg-amber-50 text-amber-900 border border-amber-200 hover:bg-amber-100/70'
                : 'bg-white hover:bg-gray-50 text-gray-700 border border-gray-200'
            }`}
            title={hideRiskBanner ? 'Show Risk Warnings & Advisory' : 'Hide Risk Warnings (Minimal View)'}
          >
            {hideRiskBanner ? (
              <>
                <EyeOff className="w-3.5 h-3.5 text-amber-600" />
                <span>Risk Hidden</span>
              </>
            ) : (
              <>
                <Eye className="w-3.5 h-3.5 text-gray-500" />
                <span>Hide Risk</span>
              </>
            )}
          </button>

          {/* Toggle Security Inspector Panel & Size Controls */}
          {email.security_analysis && (
            <div className="flex items-center gap-1.5">
              <button
                onClick={() => setShowInspector(!showInspector)}
                className={`flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-xl shadow-2xs transition cursor-pointer ${
                  showInspector
                    ? 'bg-blue-600 text-white shadow-xs'
                    : 'bg-white hover:bg-gray-50 text-gray-700 border border-gray-200'
                }`}
                title={showInspector ? 'Hide Security Details (Full-width Reading)' : 'Show Safety & Security Details'}
              >
                <ShieldCheck className={`w-3.5 h-3.5 ${showInspector ? 'text-white' : 'text-blue-600'}`} />
                <span>{showInspector ? 'Hide Details' : 'Show Details'}</span>
              </button>
            </div>
          )}

          {/* Security Badge */}
          <SecurityBadge
            category={email.risk_category}
            score={email.risk_score}
            size="md"
            showScore={!preferences.hideRiskScores}
          />

          {/* Delete Button */}
          <button
            onClick={() => onDelete(email.id)}
            className="p-1.5 text-gray-400 hover:text-red-600 hover:bg-red-50 rounded-xl transition cursor-pointer"
            title="Delete Email"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main Content Pane + Security Inspector */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left: Email Reading Pane */}
        <div className="flex-1 overflow-y-auto p-6 md:p-8 space-y-6">
          {/* Email Subject Title */}
          <h1 className="text-xl md:text-2xl font-bold text-gray-900 tracking-tight leading-snug">
            {email.subject || '(No Subject)'}
          </h1>

          {/* Sender & Timestamp Row */}
          <div className="flex items-center justify-between pt-1 text-xs">
            <div className="flex items-center gap-3">
              {/* Circular Avatar */}
              <div className="w-10 h-10 rounded-full bg-blue-100 text-blue-700 font-bold flex items-center justify-center text-sm shrink-0">
                {senderInitial}
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-bold text-gray-900 text-sm">
                    {email.sender_name || email.sender_email}
                  </span>
                  <span className="text-gray-400 font-mono text-xs">
                    &lt;{email.sender_email}&gt;
                  </span>
                </div>
              </div>
            </div>

            {/* Received Timestamp */}
            <div className="flex items-center gap-1.5 text-gray-400 text-xs font-normal">
              <Clock className="w-3.5 h-3.5 text-gray-400" />
              <span>{formattedDate(email.received_at)}</span>
            </div>
          </div>

          {/* Subline: Recipient & View Raw Headers link */}
          <div className="flex items-center justify-between text-xs text-gray-500 pt-1 pb-4 border-b border-gray-100">
            <div>
              <span>To: </span>
              <span className="text-gray-700 font-medium">{email.recipient}</span>
            </div>
            <button
              onClick={() => setShowHeaders(!showHeaders)}
              className="text-blue-600 hover:text-blue-800 font-semibold text-xs hover:underline cursor-pointer"
            >
              {showHeaders ? 'Hide Technical Headers' : 'View Technical Headers'}
            </button>
          </div>

          {/* Raw RFC Headers Box */}
          {showHeaders && (
            <div className="p-4 bg-slate-900 rounded-2xl text-slate-300 font-mono text-xs overflow-x-auto space-y-1.5 shadow-inner border border-slate-800">
              <div className="text-cyan-400 font-bold uppercase text-[11px] mb-2 tracking-wider">
                RFC 5322 Email Headers:
              </div>
              {Object.entries(email.raw_headers || {}).length > 0 ? (
                Object.entries(email.raw_headers || {}).map(([k, v]) => (
                  <div key={k} className="leading-relaxed">
                    <span className="text-cyan-300 font-semibold">{k}:</span>{' '}
                    <span className="text-slate-300">{String(v)}</span>
                  </div>
                ))
              ) : (
                <div className="text-slate-500 italic">No custom RFC headers recorded.</div>
              )}
            </div>
          )}

          {/* Prominent Plain-English Security Advisory Banner (Controlled by Risk Hide Option) */}
          {!hideRiskBanner && !preferences.hideRiskWarnings && email.risk_category === 'phishing' && (
            <div className="p-4 rounded-2xl bg-gradient-to-r from-red-500/10 via-red-500/5 to-transparent border border-red-200/80 shadow-xs space-y-2">
              <div className="flex items-center gap-2">
                <div className="p-1.5 rounded-xl bg-red-100 text-red-700">
                  <ShieldAlert className="w-5 h-5 text-red-600 animate-pulse" />
                </div>
                <div>
                  <h3 className="text-sm font-extrabold text-red-900 tracking-tight">
                    Warning: Phishing Threat Detected
                  </h3>
                  <p className="text-xs text-red-700">
                    {email.security_analysis?.what_happened
                      ? `${email.security_analysis.what_happened} ${email.security_analysis.why_risky || ''}`
                      : email.security_analysis?.executive_summary ||
                        email.security_analysis?.ai_explanation ||
                        `Deceptive email threat detected from ${email.sender_email}. Do not click links, open attachments, or share passwords.`}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[10px]">
                {!preferences.hideRiskScores && (
                  <span className="px-2 py-0.5 rounded-md bg-red-100/80 text-red-800 font-bold border border-red-200">
                    RISK: {Math.round(email.risk_score <= 1.0 ? email.risk_score * 100 : email.risk_score)}/100
                  </span>
                )}
                <span className="px-2 py-0.5 rounded-md bg-white text-gray-700 border border-gray-200">
                  Links Defanged & Protected
                </span>
                <span className="px-2 py-0.5 rounded-md bg-white text-gray-700 border border-gray-200">
                  Threat Neutralized
                </span>
              </div>
            </div>
          )}

          {!hideRiskBanner && !preferences.hideRiskWarnings && email.risk_category === 'suspicious' && (
            <div className="p-4 rounded-2xl bg-gradient-to-r from-amber-500/10 via-amber-500/5 to-transparent border border-amber-200/80 shadow-xs space-y-2">
              <div className="flex items-center gap-2">
                <div className="p-1.5 rounded-xl bg-amber-100 text-amber-700">
                  <AlertTriangle className="w-5 h-5 text-amber-600" />
                </div>
                <div>
                  <h3 className="text-sm font-extrabold text-amber-900 tracking-tight">
                    Caution: Suspicious Email Indicators Found
                  </h3>
                  <p className="text-xs text-amber-700">
                    {email.security_analysis?.what_happened
                      ? `${email.security_analysis.what_happened} ${email.security_analysis.why_risky || ''}`
                      : email.security_analysis?.executive_summary ||
                        email.security_analysis?.ai_explanation ||
                        `This message from ${email.sender_email} contains unverified external links or high-pressure requests. Double check before proceeding.`}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[10px]">
                {!preferences.hideRiskScores && (
                  <span className="px-2 py-0.5 rounded-md bg-amber-100/80 text-amber-800 font-bold border border-amber-200">
                    RISK: {Math.round(email.risk_score <= 1.0 ? email.risk_score * 100 : email.risk_score)}/100
                  </span>
                )}
                <span className="px-2 py-0.5 rounded-md bg-white text-gray-700 border border-gray-200">
                  External Domain
                </span>
              </div>
            </div>
          )}

          {!hideRiskBanner && !preferences.hideRiskWarnings && preferences.showSafeBadges && email.risk_category === 'safe' && (
            <div className="p-3.5 rounded-2xl bg-gradient-to-r from-emerald-500/10 via-emerald-500/5 to-transparent border border-emerald-200/80 shadow-xs flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="p-1.5 rounded-xl bg-emerald-100 text-emerald-700">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" />
                </div>
                <div>
                  <h4 className="text-xs font-bold text-emerald-900">
                    Verified Authentic Email
                  </h4>
                  <p className="text-[11px] text-emerald-700">
                    {email.security_analysis?.what_happened
                      ? `${email.security_analysis.what_happened} ${email.security_analysis.why_risky || ''}`
                      : email.security_analysis?.executive_summary ||
                        `Verified authentic communication from ${email.sender_email.includes('@') ? email.sender_email.split('@')[1] : email.sender_name || 'sender'}. Passed cryptographic domain authentication (SPF/DKIM/DMARC) with no malicious signatures.`}
                  </p>
                </div>
              </div>
              <span className="text-[10px] font-mono font-bold text-emerald-800 bg-emerald-100 px-2 py-0.5 rounded-full border border-emerald-300 shrink-0 hidden sm:inline-block">
                PASSED 10 STAGES
              </span>
            </div>
          )}

          {/* Rendered Email Body */}
          <div className="pt-2">
            <SanitizedBody
              htmlContent={email.body_html}
              plainContent={email.body_plain}
            />
          </div>
        </div>

        {/* Cursor Drag-to-Resize Handle */}
        {email.security_analysis && showInspector && (
          <div
            onMouseDown={handleMouseDown}
            title="Drag left or right to resize Safety Inspector"
            className={`w-3 group flex items-center justify-center cursor-col-resize select-none shrink-0 transition-all ${
              isResizing ? 'bg-blue-600/10' : 'hover:bg-slate-100'
            }`}
          >
            <div className={`w-1 rounded-full transition-all ${
              isResizing
                ? 'bg-blue-600 h-24 shadow-sm'
                : 'bg-slate-300 h-10 group-hover:bg-blue-500 group-hover:h-16'
            }`} />
          </div>
        )}

        {/* Right: Security Audit Inspector Drawer (Glossy, Rounded Card) */}
        {email.security_analysis && showInspector && (
          <div
            style={{ width: `${drawerWidth}px` }}
            className="p-2.5 sm:p-3 bg-slate-50/60 border-l border-slate-200/80 shrink-0 h-full overflow-hidden flex flex-col min-w-[340px] max-w-[850px]"
          >
            <div className="h-full w-full rounded-3xl border border-slate-200/90 bg-white shadow-xl shadow-slate-200/60 ring-1 ring-black/5 overflow-hidden flex flex-col">
              <SecurityInspector
                emailId={email.id}
                senderName={email.sender_name}
                senderEmail={email.sender_email}
                analysis={email.security_analysis}
                onActionTriggered={handleRescan}
                onClose={() => setShowInspector(false)}
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
