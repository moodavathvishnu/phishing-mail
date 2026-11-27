import React from 'react';
import { ShieldCheck, Mail, Lock, Sparkles, CheckCircle2, ArrowRight, ArrowLeft, Zap, Shield, Globe } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

interface GmailConnectCardProps {
  onBack?: () => void;
  onTryLab?: () => void;
}

export const GmailConnectCard: React.FC<GmailConnectCardProps> = ({ onBack, onTryLab }) => {
  const { loginWithGoogle, devLogin } = useAuth();
  const [isRedirecting, setIsRedirecting] = React.useState(false);
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);

  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const authErr = params.get('auth_error') || params.get('error');
    if (authErr) {
      if (authErr.includes('invalid_client') || authErr.includes('client secret is invalid')) {
        setErrorMessage('Google returned "invalid_client": The Client Secret in your .env does not match this new Client ID in Google Cloud Console. Please copy the new Client Secret from Google Console.');
      } else {
        setErrorMessage(authErr);
      }
      params.delete('auth_error');
      params.delete('error');
      const cleaned = params.toString();
      window.history.replaceState({}, document.title, `${window.location.pathname}${cleaned ? `?${cleaned}` : ''}`);
    }
  }, []);

  const handleGoogleClick = async (e: React.MouseEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setIsRedirecting(true);
    try {
      await loginWithGoogle();
    } catch (err: any) {
      setIsRedirecting(false);
      setErrorMessage(err?.message || 'Unable to reach backend authentication endpoint.');
    }
  };

  const handleDevLoginClick = async (e: React.MouseEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    try {
      await devLogin();
    } catch (err: any) {
      setErrorMessage(err?.message || 'Demo workspace login failed. Ensure the backend server is reachable.');
    }
  };

  return (
    <div className="min-h-screen w-screen bg-[#FBFBFD] text-slate-900 relative flex items-center justify-center p-4 sm:p-6 lg:p-10 font-['Plus_Jakarta_Sans',sans-serif] overflow-y-auto overflow-x-hidden selection:bg-blue-600 selection:text-white">
      {/* Subtle Apple-style ambient radial tint */}
      <div className="fixed top-0 left-1/4 w-[460px] h-[460px] bg-blue-500/8 rounded-full blur-[120px] pointer-events-none" />
      <div className="fixed bottom-0 right-1/4 w-[460px] h-[460px] bg-indigo-500/8 rounded-full blur-[120px] pointer-events-none" />

      <div className="max-w-5xl w-full relative z-10 space-y-5">
        {(onBack || onTryLab) && (
          <div className="flex items-center justify-between px-1">
            {onBack ? (
              <button
                type="button"
                onClick={onBack}
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-500 hover:text-slate-950 transition cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back to GuardMail</span>
              </button>
            ) : <span />}
            {onTryLab && (
              <button
                type="button"
                onClick={onTryLab}
                className="text-xs font-semibold text-blue-600 hover:text-blue-700 transition cursor-pointer"
              >
                Try Live Threat Lab without login →
              </button>
            )}
          </div>
        )}

      <div className="w-full grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-stretch">
        {/* Left: Architecture & Security Overview */}
        <div className="lg:col-span-7 bg-white/90 backdrop-blur-2xl rounded-[28px] border border-slate-200/85 p-7 sm:p-10 flex flex-col justify-between space-y-8 shadow-[0_20px_60px_rgba(15,23,42,0.06)]">
          <div className="space-y-5">
            <div className="flex items-center justify-between flex-wrap gap-3">
              <div className="inline-flex items-center gap-2.5">
                <div className="w-11 h-11 rounded-2xl bg-slate-950 text-white flex items-center justify-center shadow-sm">
                  <ShieldCheck className="w-6 h-6" />
                </div>
                <div>
                  <span className="text-lg font-extrabold text-slate-950 tracking-tight block leading-none">
                    GuardMail
                  </span>
                  <span className="text-[11px] font-medium text-slate-500 tracking-wide">
                    Phishing Defense Layer 2.0
                  </span>
                </div>
              </div>

              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-50 border border-emerald-200/80 text-emerald-700 text-[11px] font-semibold">
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                Zero-Trust Active
              </span>
            </div>

            <div className="space-y-3 pt-1">
              <h1 className="text-3xl sm:text-4xl font-extrabold text-slate-950 tracking-tight leading-[1.12]">
                Real-time protection for your live mailbox.
              </h1>
              <p className="text-sm text-slate-500 leading-relaxed max-w-xl">
                Connect your Gmail mailbox in read-only mode to automatically scan every incoming message across 10 neural, cryptographic, and sandbox stages before you click.
              </p>
            </div>

            {/* 2x2 Architecture Highlights */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="p-4 rounded-2xl bg-[#FBFBFD] border border-slate-200/80 space-y-1.5">
                <div className="flex items-center gap-2 text-blue-600 text-xs font-bold">
                  <Sparkles className="w-4 h-4" />
                  <span>Neural Attention + BiGRU</span>
                </div>
                <p className="text-[11px] text-slate-500 leading-relaxed">
                  Detects social-engineering urgency, BEC wire pretexts, and credential lures at token level.
                </p>
              </div>

              <div className="p-4 rounded-2xl bg-[#FBFBFD] border border-slate-200/80 space-y-1.5">
                <div className="flex items-center gap-2 text-indigo-600 text-xs font-bold">
                  <Globe className="w-4 h-4" />
                  <span>Live Link Sandboxing</span>
                </div>
                <p className="text-[11px] text-slate-500 leading-relaxed">
                  Traces redirects, homoglyph domains, and DOM password traps without exposing your browser.
                </p>
              </div>

              <div className="p-4 rounded-2xl bg-[#FBFBFD] border border-slate-200/80 space-y-1.5">
                <div className="flex items-center gap-2 text-emerald-600 text-xs font-bold">
                  <Shield className="w-4 h-4" />
                  <span>SPF / DKIM / DMARC Check</span>
                </div>
                <p className="text-[11px] text-slate-500 leading-relaxed">
                  Verifies sender envelope alignment and catches display-name impersonation spoofing.
                </p>
              </div>

              <div className="p-4 rounded-2xl bg-[#FBFBFD] border border-slate-200/80 space-y-1.5">
                <div className="flex items-center gap-2 text-slate-800 text-xs font-bold">
                  <Mail className="w-4 h-4" />
                  <span>10K Threat Intel RAG</span>
                </div>
                <p className="text-[11px] text-slate-500 leading-relaxed">
                  Correlates campaigns against MITRE ATT&amp;CK TTPs and streams inbox verdicts in real time.
                </p>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-100 flex flex-wrap items-center gap-x-6 gap-y-2 text-[11px] text-slate-500 font-medium">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
              Read-Only Gmail Scope
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-blue-600" />
              AES-256 Fernet Token Vault
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-amber-500" />
              Live SSE Inbox Stream
            </span>
          </div>
        </div>

        {/* Right: Sign-in Card */}
        <div className="lg:col-span-5 bg-white/95 backdrop-blur-2xl rounded-[28px] border border-slate-200/85 shadow-[0_20px_60px_rgba(15,23,42,0.06)] p-7 sm:p-8 flex flex-col justify-center space-y-6">
          <div className="space-y-1.5 text-center lg:text-left">
            <span className="text-[11px] font-bold uppercase tracking-wider text-blue-600">
              Secure Access
            </span>
            <h2 className="text-2xl font-extrabold text-slate-950 tracking-tight">
              Sign in to GuardMail
            </h2>
            <p className="text-xs text-slate-500 leading-relaxed">
              Connect your live Google mailbox or launch the pre-loaded demo workspace.
            </p>
          </div>

          {/* Error Banner if Google OAuth token exchange failed */}
          {errorMessage && (
            <div className="p-3.5 bg-red-50 border border-red-200 rounded-2xl text-left space-y-1 text-xs">
              <div className="flex items-center justify-between gap-2 text-red-700 font-bold">
                <div className="flex items-center gap-2">
                  <Shield className="w-4 h-4 text-red-600 shrink-0" />
                  <span>Google Authentication Notice</span>
                </div>
                <button
                  type="button"
                  onClick={() => setErrorMessage(null)}
                  className="text-red-500 hover:text-red-800 text-[11px] font-semibold cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
              <p className="text-[11px] text-red-600 leading-relaxed font-normal">
                {errorMessage}
              </p>
            </div>
          )}

          {/* Action Buttons */}
          <div className="space-y-3">
            {/* Official Google OAuth Sign-in */}
            <button
              type="button"
              onClick={handleGoogleClick}
              disabled={isRedirecting}
              className="w-full flex items-center justify-center gap-3 py-3.5 px-5 bg-slate-950 hover:bg-slate-800 text-white rounded-full font-bold text-xs sm:text-sm shadow-lg shadow-slate-900/15 transition cursor-pointer active:scale-[0.99] disabled:opacity-70"
            >
              <svg className="w-4 h-4 shrink-0 bg-white rounded-full p-0.5" viewBox="0 0 24 24">
                <path
                  fill="#4285F4"
                  d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
                />
                <path
                  fill="#34A853"
                  d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
                />
                <path
                  fill="#FBBC05"
                  d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"
                />
                <path
                  fill="#EA4335"
                  d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"
                />
              </svg>
              <span>{isRedirecting ? 'Connecting to Google...' : 'Connect Live Mailbox with Google'}</span>
              <ArrowRight className="w-4 h-4 text-slate-300" />
            </button>

            <div className="relative flex items-center py-1">
              <div className="flex-grow border-t border-slate-200" />
              <span className="shrink mx-3 text-[10px] font-semibold uppercase tracking-wider text-slate-400">or</span>
              <div className="flex-grow border-t border-slate-200" />
            </div>

            {/* Instant Sandbox Workspace Login */}
            <button
              type="button"
              onClick={handleDevLoginClick}
              className="w-full flex items-center justify-center gap-2 py-3.5 px-5 bg-slate-100 hover:bg-slate-200/80 text-slate-900 rounded-full font-bold text-xs sm:text-sm border border-slate-200/80 transition cursor-pointer active:scale-[0.99]"
            >
              <Zap className="w-4 h-4 text-blue-600" />
              <span>Instant Demo Workspace (Zero Wait)</span>
            </button>
          </div>

          <div className="p-3.5 rounded-2xl bg-[#FBFBFD] border border-slate-200/80 text-[11px] text-slate-500 leading-relaxed">
            <strong className="text-slate-800">First-time Google setup:</strong> Pick account → Click{' '}
            <span className="text-slate-800 font-semibold">Advanced</span> →{' '}
            <span className="text-slate-800 font-semibold">Go to GuardMail</span> → Check the{' '}
            <span className="text-slate-800 font-semibold">Gmail read-only</span> permission box.
          </div>

          <div className="pt-2 border-t border-slate-100 flex items-center justify-center gap-2 text-[11px] text-slate-400">
            <Lock className="w-3.5 h-3.5 text-emerald-600" />
            <span>Zero-Trust Architecture • Local SQLite Vault</span>
          </div>
        </div>
      </div>
      </div>
    </div>
  );
};
