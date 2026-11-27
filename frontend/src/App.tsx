import React, { useState, useEffect, useRef } from 'react';
import { useAuth } from './context/AuthContext';
import { useAppRouter, AppRoute } from './hooks/useAppRouter';
import { LandingPage } from './views/LandingPage';
import { GmailConnectCard } from './components/auth/GmailConnectCard';
import { AppLayout } from './components/layout/AppLayout';
import { InboxView } from './views/InboxView';
import { LiveAnalyzerView } from './views/LiveAnalyzerView';
import { TeamView } from './views/TeamView';
import { DashboardView } from './views/DashboardView';
import { ThreatIntelView } from './views/ThreatIntelView';
import { SettingsView } from './views/SettingsView';
import { PrivacyPolicyView } from './views/PrivacyPolicyView';
import { TermsConditionsView } from './views/TermsConditionsView';
import { RefreshCw, ShieldCheck, ArrowLeft, ArrowRight } from 'lucide-react';

type ViewKey = 'inbox' | 'analyzer' | 'dashboard' | 'threat-intel' | 'settings' | 'privacy' | 'terms';

const VIEW_TO_ROUTE: Record<ViewKey, AppRoute> = {
  inbox: '/inbox',
  analyzer: '/lab',
  dashboard: '/reports',
  'threat-intel': '/threat-intel',
  settings: '/settings',
  privacy: '/privacy',
  terms: '/terms',
};

const ROUTE_TO_VIEW: Partial<Record<AppRoute, ViewKey>> = {
  '/inbox': 'inbox',
  '/lab': 'analyzer',
  '/reports': 'dashboard',
  '/threat-intel': 'threat-intel',
  '/settings': 'settings',
  '/privacy': 'privacy',
  '/terms': 'terms',
};

export const App: React.FC = () => {
  const { user, isLoading } = useAuth();
  const { route, navigate } = useAppRouter();
  const [activeCategory, setActiveCategory] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedEmailId, setSelectedEmailId] = useState<string | null>(null);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncTrigger, setSyncTrigger] = useState<number>(0);
  const hadOAuthTokenRef = useRef(new URLSearchParams(window.location.search).has('token'));

  // Route OAuth callbacks & auth state cleanly without stripping ?token= or ?auth_error= prematurely
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('auth_error') || params.get('error')) {
      navigate('/auth', true, true);
      return;
    }
    if (!isLoading && user && (route === '/auth' || (route === '/' && hadOAuthTokenRef.current))) {
      hadOAuthTokenRef.current = false;
      navigate('/inbox', true);
      return;
    }
    if (!isLoading && !user && (route === '/inbox' || route === '/reports' || route === '/threat-intel' || route === '/settings')) {
      navigate('/auth', true);
    }
  }, [user, isLoading, route, navigate]);

  const handleGlobalSync = async () => {
    setIsSyncing(true);
    setSyncTrigger((prev) => prev + 1);
  };

  if (isLoading) {
    return (
      <div className="h-screen w-screen flex items-center justify-center bg-[#FBFBFD]">
        <div className="text-center space-y-3">
          <RefreshCw className="w-10 h-10 animate-spin mx-auto text-blue-600" />
          <p className="text-sm font-semibold text-slate-700">Initializing GuardMail 2.0...</p>
        </div>
      </div>
    );
  }

  // Public Landing Page (/)
  if (route === '/') {
    return <LandingPage onNavigate={navigate} />;
  }

  // Dedicated Auth Page (/auth)
  if (route === '/auth') {
    return (
      <GmailConnectCard
        onBack={() => navigate('/')}
        onTryLab={() => navigate('/lab')}
      />
    );
  }

  // Publicly accessible views: /team (always), and /lab, /privacy, /terms when logged out
  if (route === '/team' || (!user && (route === '/lab' || route === '/privacy' || route === '/terms'))) {
    return (
      <div className="min-h-screen bg-[#FBFBFD] text-slate-900 font-['Plus_Jakarta_Sans',sans-serif] flex flex-col">
        <header className="sticky top-0 z-40 bg-[#FBFBFD]/85 backdrop-blur-2xl border-b border-slate-200/70">
          <div className="max-w-6xl mx-auto px-5 sm:px-8 h-16 flex items-center justify-between">
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => navigate('/')}
                className="flex items-center gap-2.5 cursor-pointer group"
              >
                <div className="w-9 h-9 rounded-2xl bg-slate-900 text-white flex items-center justify-center shadow-xs group-hover:bg-blue-600 transition">
                  <ShieldCheck className="w-5 h-5" />
                </div>
                <span className="font-extrabold text-base tracking-tight text-slate-900">
                  GuardMail
                </span>
              </button>
              <button
                type="button"
                onClick={() => navigate('/')}
                className="hidden sm:inline-flex items-center gap-1 text-xs font-semibold text-slate-500 hover:text-slate-900 cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Home</span>
              </button>
            </div>

            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={() => navigate('/team')}
                className={`px-3.5 py-1.5 rounded-full text-xs font-semibold transition cursor-pointer ${
                  route === '/team' ? 'bg-slate-200/80 text-slate-950' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Dev Team
              </button>
              <button
                type="button"
                onClick={() => navigate('/lab')}
                className={`px-3.5 py-1.5 rounded-full text-xs font-semibold transition cursor-pointer ${
                  route === '/lab' ? 'bg-slate-200/80 text-slate-950' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Live Threat Lab
              </button>
              <button
                type="button"
                onClick={() => navigate(user ? '/inbox' : '/auth')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold shadow-xs transition cursor-pointer"
              >
                <span>{user ? 'Open Inbox' : 'Connect Gmail'}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-8 py-6">
          {route === '/lab' && <LiveAnalyzerView />}
          {route === '/team' && <TeamView />}
          {route === '/privacy' && <PrivacyPolicyView />}
          {route === '/terms' && <TermsConditionsView />}
        </main>
      </div>
    );
  }

  // Authenticated Application Workspace
  if (!user) {
    return (
      <GmailConnectCard
        onBack={() => navigate('/')}
        onTryLab={() => navigate('/lab')}
      />
    );
  }

  const activeView: ViewKey = ROUTE_TO_VIEW[route] || 'inbox';

  return (
    <AppLayout
      activeView={activeView}
      onNavigate={(view) => {
        const key = view as ViewKey;
        const targetRoute = VIEW_TO_ROUTE[key] || '/inbox';
        navigate(targetRoute);
        if (key !== 'inbox') {
          setSelectedEmailId(null);
        }
      }}
      activeCategory={activeCategory}
      onCategoryChange={(cat) => {
        setActiveCategory(cat);
        setSelectedEmailId(null);
      }}
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onSync={handleGlobalSync}
      isSyncing={isSyncing}
      onSelectEmailId={setSelectedEmailId}
    >
      <div className={activeView === 'inbox' ? 'h-full w-full' : 'hidden'}>
        <InboxView
          activeCategory={activeCategory}
          onCategoryChange={setActiveCategory}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          selectedEmailId={selectedEmailId}
          onSelectEmailId={setSelectedEmailId}
          syncTrigger={syncTrigger}
          onSyncComplete={() => setIsSyncing(false)}
        />
      </div>

      {activeView === 'analyzer' && <LiveAnalyzerView />}

      {activeView === 'dashboard' && (
        <DashboardView
          onSelectEmail={(id) => {
            setSelectedEmailId(id);
            navigate('/inbox');
          }}
        />
      )}

      {activeView === 'threat-intel' && <ThreatIntelView />}
      {activeView === 'settings' && <SettingsView onNavigate={(v) => navigate(VIEW_TO_ROUTE[v as ViewKey] || '/inbox')} />}
      {activeView === 'privacy' && <PrivacyPolicyView />}
      {activeView === 'terms' && <TermsConditionsView />}
    </AppLayout>
  );
};

export default App;
