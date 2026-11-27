import React, { useState, useEffect } from 'react';
import { Play, Sparkles, FileText, RefreshCw, Trash2, ChevronDown, ChevronUp } from 'lucide-react';
import { EmailPreset } from '../types/agentic';
import { fetchEmailPresets } from '../services/api';

interface EmailInputCardProps {
  onAnalyze: (data: {
    subject: string;
    sender: string;
    return_path: string;
    reply_to: string;
    body_plain: string;
    raw_eml?: string;
  }) => void;
  isLoading: boolean;
}

export const EmailInputCard: React.FC<EmailInputCardProps> = ({ onAnalyze, isLoading }) => {
  const [presets, setPresets] = useState<EmailPreset[]>([]);
  const [activeTab, setActiveTab] = useState<'paste' | 'structured' | 'raw'>('paste');
  const [showOptionalMeta, setShowOptionalMeta] = useState(false);

  const [pasteText, setPasteText] = useState('');
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [returnPath, setReturnPath] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [bodyPlain, setBodyPlain] = useState('');
  const [rawEml, setRawEml] = useState('');

  useEffect(() => {
    fetchEmailPresets()
      .then((data) => {
        setPresets(data);
      })
      .catch(console.error);
  }, []);

  const applyPreset = (preset: EmailPreset) => {
    setSubject(preset.subject);
    setSender(preset.sender);
    setReturnPath(preset.return_path);
    setReplyTo(preset.reply_to);
    setBodyPlain(preset.body_plain);

    const headersStr = Object.entries(preset.headers || {})
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n');
    const formattedRaw = `${headersStr}\n\n${preset.body_plain}`;
    setRawEml(formattedRaw);
    setPasteText(`From: ${preset.sender}\nSubject: ${preset.subject}\n\n${preset.body_plain}`);
  };

  const handleClear = () => {
    setPasteText('');
    setSubject('');
    setSender('');
    setReturnPath('');
    setReplyTo('');
    setBodyPlain('');
    setRawEml('');
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (activeTab === 'raw') {
      if (!rawEml.trim()) return;
      onAnalyze({
        subject: '',
        sender: '',
        return_path: '',
        reply_to: '',
        body_plain: '',
        raw_eml: rawEml,
      });
      return;
    }

    if (activeTab === 'paste') {
      const trimmed = pasteText.trim();
      if (!trimmed && !subject.trim()) return;

      // Detect if pasted text looks like email headers + body
      const hasHeaders = /^(From|Subject|Return-Path|Reply-To|Authentication-Results):/im.test(trimmed);
      if (hasHeaders && !sender.trim() && !subject.trim()) {
        onAnalyze({
          subject: '',
          sender: '',
          return_path: '',
          reply_to: '',
          body_plain: '',
          raw_eml: trimmed,
        });
      } else {
        const firstLine = trimmed.split('\n')[0]?.slice(0, 90) || 'Pasted Email Check';
        onAnalyze({
          subject: subject.trim() || firstLine,
          sender: sender.trim(),
          return_path: returnPath.trim(),
          reply_to: replyTo.trim(),
          body_plain: trimmed,
        });
      }
      return;
    }

    if (!subject.trim() && !bodyPlain.trim()) return;
    onAnalyze({
      subject,
      sender,
      return_path: returnPath,
      reply_to: replyTo,
      body_plain: bodyPlain,
    });
  };

  const canSubmit =
    activeTab === 'paste'
      ? Boolean(pasteText.trim() || subject.trim())
      : activeTab === 'raw'
      ? Boolean(rawEml.trim())
      : Boolean(subject.trim() || bodyPlain.trim());

  return (
    <div className="bg-white rounded-3xl border border-slate-200/90 p-6 sm:p-7 shadow-[0_12px_40px_rgba(15,23,42,0.04)] space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h3 className="text-base sm:text-lg font-extrabold text-slate-900 flex items-center gap-2 tracking-tight">
            <FileText className="w-4 h-4 text-blue-600" />
            <span>Paste Email to Inspect</span>
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Paste any suspicious email text, headers, or try a sample scenario below for an instant verdict.
          </p>
        </div>

        {/* Apple-style Segmented Control */}
        <div className="inline-flex bg-slate-100 p-1 rounded-full border border-slate-200/80 self-start">
          {[
            { id: 'paste', label: 'Quick Paste' },
            { id: 'structured', label: 'Fields' },
            { id: 'raw', label: 'Raw EML' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id as any)}
              className={`px-3.5 py-1.5 rounded-full text-xs font-bold transition cursor-pointer ${
                activeTab === tab.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-500 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Preset Pills */}
      {presets.length > 0 && (
        <div className="space-y-2">
          <div className="text-[11px] font-semibold text-slate-400 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-amber-500" />
            <span>Try a sample email:</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {presets.map((p) => {
              const badgeColor =
                p.type === 'PHISHING'
                  ? 'bg-red-50 border-red-200 text-red-700 hover:bg-red-100/80'
                  : p.type === 'SUSPICIOUS'
                  ? 'bg-amber-50 border-amber-200 text-amber-800 hover:bg-amber-100/80'
                  : 'bg-emerald-50 border-emerald-200 text-emerald-700 hover:bg-emerald-100/80';

              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => applyPreset(p)}
                  className={`text-xs px-3 py-1.5 rounded-full border transition text-left flex items-center gap-2 cursor-pointer ${badgeColor}`}
                >
                  <span className="w-1.5 h-1.5 rounded-full bg-current" />
                  <span className="font-semibold">{p.name}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Ingestion Form */}
      <form onSubmit={handleSubmit} className="space-y-4">
        {activeTab === 'paste' && (
          <div className="space-y-3">
            <textarea
              rows={6}
              value={pasteText}
              onChange={(e) => setPasteText(e.target.value)}
              placeholder="Paste any suspicious email content, links, or full headers here (e.g. From: ... Subject: ... Body)..."
              className="w-full bg-slate-50/70 hover:bg-slate-50 focus:bg-white border border-slate-200 rounded-2xl p-4 text-xs sm:text-sm text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 transition resize-y leading-relaxed"
            />

            <div>
              <button
                type="button"
                onClick={() => setShowOptionalMeta(!showOptionalMeta)}
                className="inline-flex items-center gap-1 text-xs font-semibold text-slate-500 hover:text-slate-800 cursor-pointer"
              >
                {showOptionalMeta ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                <span>Optional sender &amp; subject details</span>
              </button>

              {showOptionalMeta && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3">
                  <input
                    type="text"
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    placeholder='Sender (e.g. "Support" <alert@domain.com>)'
                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500"
                  />
                  <input
                    type="text"
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    placeholder="Subject line"
                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500"
                  />
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'structured' && (
          <div className="space-y-3">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">
                  Sender (From)
                </label>
                <input
                  type="text"
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder='"Microsoft IT Security" <support@sec-micros0ft-auth.xyz>'
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs font-mono text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500"
                />
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">
                  Subject Line
                </label>
                <input
                  type="text"
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="ACTION REQUIRED: Verify credentials immediately"
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs text-slate-900 font-semibold focus:bg-white focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">
                  Return-Path (Optional)
                </label>
                <input
                  type="text"
                  value={returnPath}
                  onChange={(e) => setReturnPath(e.target.value)}
                  placeholder="bounce@sec-micros0ft-auth.xyz"
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs font-mono text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500"
                />
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-500 mb-1">
                  Reply-To (Optional)
                </label>
                <input
                  type="text"
                  value={replyTo}
                  onChange={(e) => setReplyTo(e.target.value)}
                  placeholder="attacker@sec-micros0ft-auth.xyz"
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs font-mono text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-[11px] font-semibold text-slate-500 mb-1">
                Email Body Content
              </label>
              <textarea
                rows={4}
                value={bodyPlain}
                onChange={(e) => setBodyPlain(e.target.value)}
                placeholder="Paste email body text or HTML content here..."
                className="w-full bg-slate-50 border border-slate-200 rounded-2xl p-3.5 text-xs text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500 resize-y"
              />
            </div>
          </div>
        )}

        {activeTab === 'raw' && (
          <div>
            <label className="block text-[11px] font-semibold text-slate-500 mb-1">
              Raw RFC 5322 Email / MIME Content (Headers + Body)
            </label>
            <textarea
              rows={8}
              value={rawEml}
              onChange={(e) => setRawEml(e.target.value)}
              placeholder={'From: user@domain.com\nSubject: Urgent\nAuthentication-Results: spf=pass...\n\nEmail body goes here...'}
              className="w-full bg-slate-50 border border-slate-200 rounded-2xl p-3.5 text-xs font-mono text-slate-900 focus:bg-white focus:outline-none focus:border-blue-500 resize-y"
            />
          </div>
        )}

        <div className="pt-1 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-semibold text-slate-500 hover:text-slate-800 hover:bg-slate-100 transition cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>

          <button
            type="submit"
            disabled={isLoading || !canSubmit}
            className="inline-flex items-center gap-2 px-6 py-2.5 rounded-full font-bold text-xs sm:text-sm text-white bg-slate-950 hover:bg-slate-800 shadow-lg shadow-slate-900/15 transition-all disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
          >
            {isLoading ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Scanning Across 10 Stages...</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>Scan Email Now</span>
              </>
            )}
          </button>
        </div>
      </form>
    </div>
  );
};
