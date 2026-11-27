import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  ArrowRight,
  Sparkles,
  Lock,
  Zap,
  Globe,
  MailCheck,
  CheckCircle2,
  Cpu,
  ChevronDown,
  Layers,
  Database,
  Menu,
  X,
} from 'lucide-react';
import { AppRoute } from '../hooks/useAppRouter';
import { useAuth } from '../context/AuthContext';

interface LandingPageProps {
  onNavigate: (to: AppRoute) => void;
}

const DEMO_SCENARIOS = [
  {
    id: 'phishing',
    label: 'Phishing Attack',
    verdict: 'PHISHING DETECTED',
    risk: 96,
    confidence: 98,
    badgeClass: 'bg-red-50 text-red-700 border-red-200',
    barClass: 'from-orange-500 to-red-600',
    sender: '"Microsoft IT Security" <support@sec-micros0ft-auth.xyz>',
    subject: 'ACTION REQUIRED: Your Microsoft 365 Password Expires in 24 Hours',
    whatHappened:
      'The sender pretends to be Microsoft IT Security, but originates from lookalike domain sec-micros0ft-auth.xyz.',
    whyRisky:
      'Homoglyph digit substitution ("0" for "o"), failed SPF/DMARC, and a sandboxed link containing a hidden password form.',
    whatToDo:
      'Do not click the button or enter credentials. Delete or quarantine this message immediately.',
  },
  {
    id: 'suspicious',
    label: 'Suspicious Invoice',
    risk: 58,
    confidence: 82,
    verdict: 'NEEDS REVIEW',
    badgeClass: 'bg-amber-50 text-amber-800 border-amber-200',
    barClass: 'from-yellow-400 to-amber-500',
    sender: '"Global Billing Desk" <accounts@transact-fast-system.com>',
    subject: 'Past Due: Invoice #84102 — Final Collection Notice',
    whatHappened:
      'An external vendor domain with no prior mailbox history is demanding urgent wire payment today.',
    whyRisky:
      'Coercive legal escalation language ("prevent legal referral") paired with a recently registered domain.',
    whatToDo:
      'Verify the invoice directly with your Finance team using an existing trusted phone number or portal.',
  },
  {
    id: 'safe',
    label: 'Verified Safe',
    risk: 8,
    confidence: 97,
    verdict: 'VERIFIED SAFE',
    badgeClass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    barClass: 'from-teal-400 to-emerald-500',
    sender: '"GitHub" <notifications@github.com>',
    subject: 'Security alert: Dependabot updates available for your repository',
    whatHappened:
      'Authentic developer notification from github.com with valid SPF, DKIM, and DMARC alignment.',
    whyRisky:
      'All embedded links point strictly to official github.com routes with zero credential traps or urgency manipulation.',
    whatToDo:
      'Safe to review normally inside your inbox or GitHub repository settings.',
  },
] as const;

const PIPELINE_STAGES = [
  { num: '01', name: 'Email Features', detail: 'Extracts lexical urgency cues, URL structure, reply-to mismatches, and RFC 5322 header signals.' },
  { num: '02', name: 'Token Encoder', detail: 'Encodes subject, sender, and body tokens into dense contextual embeddings via trained neural weights.' },
  { num: '03', name: '8-Head Attention', detail: 'Highlights high-risk trigger tokens like artificial deadlines, wire demands, and credential prompts.' },
  { num: '04', name: 'BiGRU Sequence', detail: 'Captures bidirectional persuasion patterns and escalation velocity across the full message.' },
  { num: '05', name: 'Feature Fusion', detail: 'Combines neural sequence scores with calibrated tabular metadata into a unified threat vector.' },
  { num: '06', name: 'Agentic Router', detail: 'Dynamically routes the email to specialized investigators based on spoofing, link, or BEC signals.' },
  { num: '07', name: 'Tri-Agent Swarm', detail: 'Runs Content, URL Forensics, and Header Auth agents concurrently off the main thread.' },
  { num: '08', name: 'Live Sandbox & RAG', detail: 'Inspects live redirect chains, DOM forms, and correlates against 10,000 MITRE ATT&CK TTPs.' },
  { num: '09', name: 'Cross-Correlation', detail: 'Fuses corroborating and contradicting evidence across all agents into a confidence matrix.' },
  { num: '10', name: 'Final Decision', detail: 'Applies deterministic gatekeeper rules and generates plain-English What / Why / Action guidance.' },
];

const FAQS = [
  {
    q: 'Do I need to sign in to test an email?',
    a: 'No. Open Live Threat Lab (/lab) directly from the hero or navigation bar, paste any suspicious email text or headers, and get an instant 10-stage verdict with no account required.',
  },
  {
    q: 'How does GuardMail protect my Gmail privacy?',
    a: 'Google OAuth requests read-only Gmail access (gmail.readonly). Refresh tokens are encrypted at rest with AES-256 Fernet in your local SQLite vault, and GuardMail never sends emails or shares data externally.',
  },
  {
    q: 'How does real-time inbox protection work?',
    a: 'Once connected, GuardMail paginates your Gmail inbox in the background and streams new verdicts live over Server-Sent Events (SSE) without freezing your mailbox UI.',
  },
];

export const LandingPage: React.FC<LandingPageProps> = ({ onNavigate }) => {
  const { user, devLogin } = useAuth();
  const [activeScenarioIdx, setActiveScenarioIdx] = useState(0);
  const [activeStageIdx, setActiveStageIdx] = useState(0);
  const [openFaqIdx, setOpenFaqIdx] = useState<number | null>(0);
  const [isScrolled, setIsScrolled] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setIsScrolled(window.scrollY > 18);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const scenario = DEMO_SCENARIOS[activeScenarioIdx];
  const activeStage = PIPELINE_STAGES[activeStageIdx];

  const handleDemoStart = async () => {
    try {
      await devLogin();
      onNavigate('/inbox');
    } catch {
      onNavigate('/auth');
    }
  };

  return (
    <div className="min-h-screen bg-[#FBFBFD] text-slate-900 font-['Plus_Jakarta_Sans',sans-serif] selection:bg-blue-600 selection:text-white overflow-x-clip">
      {/* Apple-Style Fixed Glass Navigation (never shifts on scroll) */}
      <div className="fixed top-0 left-0 right-0 z-40 px-3 sm:px-6 pt-3 pointer-events-none">
        <header
          className={`pointer-events-auto max-w-6xl mx-auto transition-colors duration-200 rounded-full border h-14 backdrop-blur-xl backdrop-saturate-150 ring-1 ring-white/60 ${
            isScrolled
              ? 'bg-white/55 border-slate-200/80 shadow-[0_12px_40px_rgba(15,23,42,0.08)]'
              : 'bg-white/35 border-white/70 shadow-[0_4px_24px_rgba(15,23,42,0.05)]'
          } px-4 sm:px-6 flex items-center justify-between gap-4`}
        >
          {/* Left: Brand */}
          <button
            type="button"
            onClick={() => {
              setMobileMenuOpen(false);
              onNavigate('/');
            }}
            className="flex items-center gap-2.5 cursor-pointer group shrink-0"
          >
            <div className="w-9 h-9 rounded-full bg-slate-950 text-white flex items-center justify-center shadow-xs group-hover:bg-blue-600 transition duration-200">
              <ShieldCheck className="w-4.5 h-4.5" />
            </div>
            <div className="text-left flex items-center gap-2">
              <span className="font-extrabold text-sm sm:text-base tracking-tight text-slate-950 leading-none">
                GuardMail
              </span>
            </div>
          </button>

          {/* Center: Pill Navigation */}
          <nav className="hidden md:flex items-center gap-1 bg-slate-100/75 p-1 rounded-full border border-slate-200/60 text-xs font-semibold text-slate-600">
            <a
              href="#capabilities"
              className="px-3.5 py-1.5 rounded-full hover:bg-white hover:text-slate-950 hover:shadow-2xs transition"
            >
              Capabilities
            </a>
            <a
              href="#pipeline"
              className="px-3.5 py-1.5 rounded-full hover:bg-white hover:text-slate-950 hover:shadow-2xs transition"
            >
              10-Stage Engine
            </a>
            <button
              type="button"
              onClick={() => onNavigate('/lab')}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full hover:bg-white hover:text-slate-950 hover:shadow-2xs transition cursor-pointer"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
              <span>Live Threat Lab</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('/team')}
              className="px-3.5 py-1.5 rounded-full hover:bg-white hover:text-slate-950 hover:shadow-2xs transition cursor-pointer"
            >
              Dev Team
            </button>
            <a
              href="#faq"
              className="px-3.5 py-1.5 rounded-full hover:bg-white hover:text-slate-950 hover:shadow-2xs transition"
            >
              FAQ
            </a>
          </nav>

          {/* Right: Actions + Mobile Menu */}
          <div className="flex items-center gap-2 shrink-0">
            {user ? (
              <button
                type="button"
                onClick={() => onNavigate('/inbox')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-slate-950 hover:bg-slate-800 text-white text-xs font-bold shadow-xs transition cursor-pointer"
              >
                <span>Open Inbox</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => onNavigate('/lab')}
                  className="hidden sm:inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-slate-700 hover:text-slate-950 hover:bg-slate-100 text-xs font-semibold transition cursor-pointer"
                >
                  <span>Try Lab</span>
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('/auth')}
                  className="inline-flex items-center gap-1.5 px-4 sm:px-5 py-2 rounded-full bg-slate-950 hover:bg-slate-800 text-white text-xs font-bold shadow-sm transition cursor-pointer"
                >
                  <span>Sign In</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </>
            )}

            <button
              type="button"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label="Toggle navigation menu"
              className="md:hidden p-2 rounded-full text-slate-600 hover:text-slate-950 hover:bg-slate-100 transition cursor-pointer"
            >
              {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </header>

        {/* Mobile Dropdown Drawer */}
        <AnimatePresence>
          {mobileMenuOpen && (
            <motion.div
              initial={{ opacity: 0, y: -8, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -8, scale: 0.98 }}
              transition={{ duration: 0.18 }}
              className="pointer-events-auto md:hidden max-w-6xl mx-auto mt-2 bg-white/95 backdrop-blur-2xl rounded-3xl border border-slate-200/90 shadow-xl p-4 space-y-1.5 text-xs font-semibold text-slate-700"
            >
              <a
                href="#capabilities"
                onClick={() => setMobileMenuOpen(false)}
                className="block px-4 py-2.5 rounded-2xl hover:bg-slate-100 hover:text-slate-950"
              >
                Capabilities
              </a>
              <a
                href="#pipeline"
                onClick={() => setMobileMenuOpen(false)}
                className="block px-4 py-2.5 rounded-2xl hover:bg-slate-100 hover:text-slate-950"
              >
                10-Stage Engine
              </a>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  onNavigate('/lab');
                }}
                className="w-full text-left px-4 py-2.5 rounded-2xl hover:bg-slate-100 hover:text-slate-950 flex items-center gap-2 cursor-pointer"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                <span>Live Threat Lab (No Login)</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  onNavigate('/team');
                }}
                className="w-full text-left px-4 py-2.5 rounded-2xl hover:bg-slate-100 hover:text-slate-950 cursor-pointer"
              >
                Dev Team
              </button>
              <a
                href="#faq"
                onClick={() => setMobileMenuOpen(false)}
                className="block px-4 py-2.5 rounded-2xl hover:bg-slate-100 hover:text-slate-950"
              >
                FAQ
              </a>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {/* Hero Section with Blurred Moving Ambient Background */}
      <section className="relative overflow-hidden pt-28 sm:pt-32 pb-16">
        {/* Moving Blurred Background Orbs */}
        <div className="absolute inset-0 pointer-events-none overflow-hidden">
          <motion.div
            animate={{
              x: [-40, 60, -20],
              y: [-20, 45, -10],
              scale: [1, 1.15, 0.95],
            }}
            transition={{ duration: 18, repeat: Infinity, repeatType: 'mirror', ease: 'easeInOut' }}
            className="absolute -top-24 left-[12%] w-[420px] h-[420px] rounded-full bg-blue-400/25 blur-[115px]"
          />
          <motion.div
            animate={{
              x: [50, -60, 25],
              y: [20, -40, 35],
              scale: [1.05, 0.92, 1.12],
            }}
            transition={{ duration: 22, repeat: Infinity, repeatType: 'mirror', ease: 'easeInOut' }}
            className="absolute top-10 right-[10%] w-[460px] h-[460px] rounded-full bg-indigo-400/20 blur-[125px]"
          />
          <motion.div
            animate={{
              x: [-30, 40, -50],
              y: [30, -25, 15],
              scale: [0.95, 1.1, 1],
            }}
            transition={{ duration: 16, repeat: Infinity, repeatType: 'mirror', ease: 'easeInOut' }}
            className="absolute -bottom-24 left-[38%] w-[380px] h-[380px] rounded-full bg-cyan-300/25 blur-[110px]"
          />
        </div>

        <div className="relative z-10 max-w-6xl mx-auto px-5 sm:px-8 space-y-14">
          <motion.div
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
            className="text-center max-w-3xl mx-auto space-y-6"
          >
            <div className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full bg-white/85 backdrop-blur-xl border border-slate-200/90 shadow-2xs text-xs font-semibold text-slate-700">
              <Sparkles className="w-3.5 h-3.5 text-blue-600" />
              <span>10-Stage Neural-Agentic Email Protection</span>
            </div>

            <h1 className="text-4xl sm:text-6xl font-extrabold tracking-tight text-slate-950 leading-[1.07]">
              Email security that thinks before you click.
            </h1>

            <p className="text-base sm:text-lg text-slate-600 leading-relaxed max-w-2xl mx-auto font-normal">
              Paste any suspicious email for an instant forensic verdict with zero sign-up, or connect Gmail in read-only mode for real-time inbox protection.
            </p>

            <div className="flex flex-col sm:flex-row items-center justify-center gap-3 pt-2">
              <motion.button
                whileHover={{ scale: 1.02 }}
                whileTap={{ scale: 0.98 }}
                type="button"
                onClick={() => onNavigate('/lab')}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-7 py-3.5 rounded-full bg-slate-950 hover:bg-slate-800 text-white text-sm font-bold shadow-xl shadow-slate-900/15 transition cursor-pointer"
              >
                <Cpu className="w-4 h-4 text-cyan-300" />
                <span>Try Live Threat Lab — No Login</span>
                <ArrowRight className="w-4 h-4" />
              </motion.button>

              <motion.button
                whileHover={{ scale: 1.02 }}
                whileTap={{ scale: 0.98 }}
                type="button"
                onClick={() => onNavigate(user ? '/inbox' : '/auth')}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-7 py-3.5 rounded-full bg-white/90 backdrop-blur-xl hover:bg-white text-slate-900 border border-slate-200/90 text-sm font-bold shadow-sm transition cursor-pointer"
              >
                <MailCheck className="w-4 h-4 text-blue-600" />
                <span>{user ? 'Go to Protected Inbox' : 'Connect Gmail Mailbox'}</span>
              </motion.button>
            </div>

            {!user && (
              <div>
                <button
                  type="button"
                  onClick={handleDemoStart}
                  className="text-xs font-semibold text-blue-600 hover:text-blue-700 transition cursor-pointer"
                >
                  Or explore the pre-loaded Demo Workspace →
                </button>
              </div>
            )}
          </motion.div>

          {/* Interactive 3-Scenario Live Detection Showcase */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.7, delay: 0.12, ease: [0.22, 1, 0.36, 1] }}
            className="bg-white/85 backdrop-blur-2xl rounded-[32px] border border-slate-200/90 shadow-[0_24px_70px_rgba(15,23,42,0.08)] p-6 sm:p-9"
          >
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-6 border-b border-slate-100">
              <div>
                <span className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-blue-600">
                  <Zap className="w-3.5 h-3.5" />
                  Interactive Detection Preview
                </span>
                <h2 className="text-xl sm:text-2xl font-extrabold tracking-tight text-slate-950 mt-0.5">
                  See how GuardMail explains every threat in plain English.
                </h2>
              </div>

              {/* Animated Segmented Scenario Switcher */}
              <div className="inline-flex bg-slate-100/90 p-1 rounded-full border border-slate-200/80 self-start">
                {DEMO_SCENARIOS.map((item, idx) => {
                  const active = idx === activeScenarioIdx;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setActiveScenarioIdx(idx)}
                      className={`relative px-3.5 py-1.5 rounded-full text-xs font-bold transition cursor-pointer ${
                        active ? 'text-slate-950' : 'text-slate-500 hover:text-slate-900'
                      }`}
                    >
                      {active && (
                        <motion.span
                          layoutId="scenarioPill"
                          transition={{ type: 'spring', stiffness: 420, damping: 32 }}
                          className="absolute inset-0 bg-white rounded-full shadow-xs"
                        />
                      )}
                      <span className="relative z-10">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <AnimatePresence mode="wait">
              <motion.div
                key={scenario.id}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.22 }}
                className="grid grid-cols-1 lg:grid-cols-12 gap-6 pt-6 items-start"
              >
                {/* Left Email Header & Score */}
                <div className="lg:col-span-5 bg-[#FBFBFD] rounded-2xl border border-slate-200/80 p-5 space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-bold border ${scenario.badgeClass}`}>
                      {scenario.id === 'phishing' ? (
                        <ShieldAlert className="w-3.5 h-3.5" />
                      ) : scenario.id === 'suspicious' ? (
                        <AlertTriangle className="w-3.5 h-3.5" />
                      ) : (
                        <ShieldCheck className="w-3.5 h-3.5" />
                      )}
                      {scenario.verdict}
                    </span>
                    <span className="text-xs font-mono font-bold text-slate-700">
                      {scenario.confidence}% Conf
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-[11px] text-slate-400 font-semibold uppercase tracking-wider">From</div>
                    <div className="text-xs font-mono text-slate-700 break-all bg-white px-3 py-2 rounded-xl border border-slate-200/70">
                      {scenario.sender}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <div className="text-[11px] text-slate-400 font-semibold uppercase tracking-wider">Subject</div>
                    <div className="text-sm font-bold text-slate-900">{scenario.subject}</div>
                  </div>

                  <div className="space-y-1.5 pt-1">
                    <div className="flex justify-between text-xs font-bold">
                      <span className="text-slate-500">Composite Risk Score</span>
                      <span className="font-mono text-slate-950">{scenario.risk} / 100</span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-200/80 overflow-hidden">
                      <motion.div
                        initial={{ width: 0 }}
                        animate={{ width: `${scenario.risk}%` }}
                        transition={{ duration: 0.45, ease: 'easeOut' }}
                        className={`h-full rounded-full bg-gradient-to-r ${scenario.barClass}`}
                      />
                    </div>
                  </div>
                </div>

                {/* Right Plain-English Breakdown */}
                <div className="lg:col-span-7 space-y-3">
                  <div className="p-4 rounded-2xl bg-[#FBFBFD] border border-slate-200/80">
                    <div className="text-xs font-bold text-slate-900 mb-1">What happened</div>
                    <p className="text-xs text-slate-600 leading-relaxed">{scenario.whatHappened}</p>
                  </div>
                  <div className="p-4 rounded-2xl bg-[#FBFBFD] border border-slate-200/80">
                    <div className="text-xs font-bold text-slate-900 mb-1">Why it matters</div>
                    <p className="text-xs text-slate-600 leading-relaxed">{scenario.whyRisky}</p>
                  </div>
                  <div className="p-4 rounded-2xl bg-blue-50/70 border border-blue-200/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-bold text-blue-950 mb-0.5">Recommended action</div>
                      <p className="text-xs text-blue-900 leading-relaxed">{scenario.whatToDo}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onNavigate('/lab')}
                      className="shrink-0 inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-slate-950 hover:bg-slate-800 text-white text-xs font-bold transition cursor-pointer"
                    >
                      <span>Test in Lab</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </motion.div>
            </AnimatePresence>
          </motion.div>
        </div>
      </section>

      <main className="max-w-6xl mx-auto px-5 sm:px-8 pb-20 space-y-20">
        {/* 3-Card Bento Capabilities */}
        <section id="capabilities" className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {[
            {
              icon: Cpu,
              bg: 'bg-blue-50 text-blue-600',
              title: 'Neural Language Scanner',
              desc: 'Trained PyTorch Multi-Head Attention + BiGRU model flags urgent coercion, BEC wire traps, and credential lures.',
            },
            {
              icon: Globe,
              bg: 'bg-emerald-50 text-emerald-600',
              title: 'Safe Link Sandboxing',
              desc: 'Inspects redirects, newly registered domains, punycode homoglyphs, and hidden password forms before you click.',
            },
            {
              icon: Lock,
              bg: 'bg-indigo-50 text-indigo-600',
              title: 'Real-Time Gmail Sync',
              desc: 'Read-only OAuth 2.0 with AES-256 token encryption streams incoming inbox messages live via SSE.',
            },
          ].map((card, i) => {
            const Icon = card.icon;
            return (
              <motion.div
                key={card.title}
                initial={{ opacity: 0, y: 16 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.25 }}
                transition={{ duration: 0.45, delay: i * 0.08 }}
                whileHover={{ y: -4 }}
                className="bg-white rounded-3xl border border-slate-200/90 p-7 space-y-3 shadow-2xs hover:shadow-md transition-shadow"
              >
                <div className={`w-11 h-11 rounded-2xl flex items-center justify-center ${card.bg}`}>
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="text-base font-extrabold text-slate-900">{card.title}</h3>
                <p className="text-xs text-slate-500 leading-relaxed">{card.desc}</p>
              </motion.div>
            );
          })}
        </section>

        {/* Interactive 10-Stage Pipeline Stepper */}
        <section
          id="pipeline"
          className="bg-white rounded-[32px] border border-slate-200/90 p-6 sm:p-9 shadow-2xs space-y-6"
        >
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
            <div className="space-y-1.5">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-indigo-600">
                <Layers className="w-3.5 h-3.5" />
                10-Stage Architecture
              </span>
              <h2 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-950">
                Inspect every layer of the defense pipeline.
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('/lab')}
              className="inline-flex items-center gap-1.5 text-xs font-bold text-blue-600 hover:text-blue-700 cursor-pointer"
            >
              <span>Run a live 10-stage scan</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
            {PIPELINE_STAGES.map((st, idx) => {
              const selected = idx === activeStageIdx;
              return (
                <button
                  key={st.num}
                  type="button"
                  onClick={() => setActiveStageIdx(idx)}
                  className={`relative p-3 rounded-2xl border text-left transition cursor-pointer ${
                    selected
                      ? 'border-slate-950 bg-slate-950 text-white shadow-sm'
                      : 'border-slate-200/80 bg-[#FBFBFD] hover:bg-slate-100/80 text-slate-700'
                  }`}
                >
                  <div className={`text-[10px] font-mono font-bold ${selected ? 'text-cyan-300' : 'text-slate-400'}`}>
                    STAGE {st.num}
                  </div>
                  <div className="text-xs font-bold mt-0.5 truncate">{st.name}</div>
                </button>
              );
            })}
          </div>

          <AnimatePresence mode="wait">
            <motion.div
              key={activeStage.num}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.18 }}
              className="p-5 rounded-2xl bg-[#FBFBFD] border border-slate-200/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
            >
              <div className="space-y-1">
                <div className="text-xs font-mono font-bold text-blue-600">
                  STAGE {activeStage.num} — {activeStage.name.toUpperCase()}
                </div>
                <p className="text-sm text-slate-700 leading-relaxed">{activeStage.detail}</p>
              </div>
              <span className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-bold">
                <CheckCircle2 className="w-3.5 h-3.5" />
                Active
              </span>
            </motion.div>
          </AnimatePresence>
        </section>

        {/* Interactive FAQ Accordion */}
        <section id="faq" className="max-w-3xl mx-auto space-y-4">
          <div className="text-center space-y-1.5 pb-2">
            <h2 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-950">
              Frequently Asked Questions
            </h2>
            <p className="text-xs sm:text-sm text-slate-500">
              Clear answers about privacy, live Gmail sync, and no-login scanning.
            </p>
          </div>

          <div className="space-y-3">
            {FAQS.map((item, idx) => {
              const isOpen = openFaqIdx === idx;
              return (
                <div
                  key={item.q}
                  className="bg-white rounded-2xl border border-slate-200/90 overflow-hidden shadow-2xs"
                >
                  <button
                    type="button"
                    onClick={() => setOpenFaqIdx(isOpen ? null : idx)}
                    className="w-full px-5 py-4 flex items-center justify-between text-left gap-4 cursor-pointer"
                  >
                    <span className="text-sm font-bold text-slate-900">{item.q}</span>
                    <ChevronDown
                      className={`w-4 h-4 text-slate-400 shrink-0 transition-transform duration-200 ${
                        isOpen ? 'rotate-180 text-slate-900' : ''
                      }`}
                    />
                  </button>
                  <AnimatePresence initial={false}>
                    {isOpen && (
                      <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        transition={{ duration: 0.22 }}
                        className="overflow-hidden"
                      >
                        <p className="px-5 pb-4 text-xs sm:text-sm text-slate-600 leading-relaxed">
                          {item.a}
                        </p>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              );
            })}
          </div>
        </section>
      </main>

      {/* Rich Apple-Style Multi-Column Footer */}
      <footer className="bg-white border-t border-slate-200/80 pt-12 pb-8 px-5 sm:px-8">
        <div className="max-w-6xl mx-auto space-y-10">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-8">
            <div className="lg:col-span-5 space-y-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-slate-950 text-white flex items-center justify-center">
                  <ShieldCheck className="w-4 h-4" />
                </div>
                <span className="font-extrabold text-sm text-slate-950">GuardMail 2.0</span>
              </div>
              <p className="text-xs text-slate-500 leading-relaxed max-w-sm">
                10-Stage Neural-Agentic email protection combining PyTorch attention models, live link sandboxing, cryptographic auth checks, and 10K Threat Intel RAG.
              </p>
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 text-[11px] font-semibold">
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                All 10 Defense Stages Operational
              </div>
            </div>

            <div className="lg:col-span-2 space-y-2.5 text-xs">
              <div className="font-bold text-slate-900">Product</div>
              <div className="flex flex-col gap-2 text-slate-500">
                <button type="button" onClick={() => onNavigate('/lab')} className="text-left hover:text-slate-950 cursor-pointer">
                  Live Threat Lab
                </button>
                <button type="button" onClick={() => onNavigate('/inbox')} className="text-left hover:text-slate-950 cursor-pointer">
                  Protected Inbox
                </button>
                <button type="button" onClick={() => onNavigate('/reports')} className="text-left hover:text-slate-950 cursor-pointer">
                  Safety Report
                </button>
                <button type="button" onClick={() => onNavigate('/threat-intel')} className="text-left hover:text-slate-950 cursor-pointer">
                  Threat Intel RAG
                </button>
              </div>
            </div>

            <div className="lg:col-span-3 space-y-2.5 text-xs">
              <div className="font-bold text-slate-900">Security</div>
              <div className="flex flex-col gap-2 text-slate-500">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-slate-400" />
                  Read-Only Gmail OAuth 2.0
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 text-slate-400" />
                  AES-256 Token Vault
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-slate-400" />
                  Local Neural + RAG Pipeline
                </span>
              </div>
            </div>

            <div className="lg:col-span-2 space-y-2.5 text-xs">
              <div className="font-bold text-slate-900">Account &amp; Legal</div>
              <div className="flex flex-col gap-2 text-slate-500">
                <button type="button" onClick={() => onNavigate('/auth')} className="text-left hover:text-slate-950 cursor-pointer">
                  Sign In / Connect Gmail
                </button>
                <button type="button" onClick={() => onNavigate('/privacy')} className="text-left hover:text-slate-950 cursor-pointer">
                  Privacy Policy
                </button>
                <button type="button" onClick={() => onNavigate('/terms')} className="text-left hover:text-slate-950 cursor-pointer">
                  Terms of Service
                </button>
              </div>
            </div>
          </div>

          <div className="pt-6 border-t border-slate-100 flex flex-col sm:flex-row items-center justify-between gap-3 text-[11px] text-slate-400">
            <span>© 2026 GuardMail — Agentic Phishing Defense Layer 2.0</span>
            <span>Zero-Trust Architecture • Local SQLite Storage</span>
          </div>
        </div>
      </footer>
    </div>
  );
};
