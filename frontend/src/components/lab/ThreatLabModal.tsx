import React, { useState, useEffect } from 'react';
import { Sparkles, Play, X, RefreshCw, FileText, Send, ShieldAlert } from 'lucide-react';
import { api } from '../../services/api';
import { EmailPreset } from '../../types/agentic';

interface Props {
  isOpen: boolean;
  onClose: () => void;
  onIngestSuccess: (emailId: string) => void;
}

export const ThreatLabModal: React.FC<Props> = ({ isOpen, onClose, onIngestSuccess }) => {
  const [presets, setPresets] = useState<EmailPreset[]>([]);
  const [activeTab, setActiveTab] = useState<'structured' | 'raw'>('structured');
  const [isLoading, setIsLoading] = useState(false);

  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [returnPath, setReturnPath] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [bodyPlain, setBodyPlain] = useState('');
  const [rawEml, setRawEml] = useState('');

  useEffect(() => {
    if (isOpen) {
      api.getPresets().then((data) => {
        setPresets(data);
        if (data.length > 0) {
          applyPreset(data[0]);
        }
      }).catch(console.error);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const applyPreset = (preset: EmailPreset) => {
    setSubject(preset.subject);
    setSender(preset.sender);
    setReturnPath(preset.return_path);
    setReplyTo(preset.reply_to);
    setBodyPlain(preset.body_plain);

    const headersStr = Object.entries(preset.headers || {})
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n');
    setRawEml(`${headersStr}\n\n${preset.body_plain}`);
  };

  const handleRunSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    try {
      const res = await api.ingestEmail({
        subject: activeTab === 'structured' ? subject : '',
        sender: activeTab === 'structured' ? sender : '',
        return_path: returnPath,
        reply_to: replyTo,
        body_plain: activeTab === 'structured' ? bodyPlain : '',
        raw_eml: activeTab === 'raw' ? rawEml : undefined
      });
      onIngestSuccess(res.email_id);
      onClose();
    } catch (err) {
      console.error('Simulation error', err);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-in fade-in duration-200">
      <div className="bg-slate-900/95 backdrop-blur-2xl rounded-3xl border border-slate-700/80 p-6 sm:p-7 max-w-2xl w-full shadow-[0_25px_60px_rgba(0,0,0,0.6)] space-y-4 ring-1 ring-white/10 text-slate-100 animate-in zoom-in-95 duration-200">
        
        {/* Header */}
        <div className="flex items-center justify-between pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-blue-500/15 text-blue-400 border border-blue-500/30">
              <Sparkles className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-extrabold text-white">
                Threat Simulation & Safety Lab
              </h3>
              <p className="text-xs text-slate-400">
                Choose a sample email below to see how the AI detects scam patterns in real-time
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1.5 rounded-xl hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Preset Pills */}
        <div className="space-y-2">
          <div className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">
            Choose a Test Email Sample:
          </div>
          <div className="flex flex-wrap gap-2">
            {presets.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => applyPreset(p)}
                className={`text-xs px-3 py-1.5 rounded-xl border transition text-left flex items-center gap-2 font-semibold cursor-pointer ${
                  p.type === 'PHISHING'
                    ? 'bg-red-500/15 text-red-300 border-red-500/40 hover:bg-red-500/25'
                    : p.type === 'SUSPICIOUS'
                    ? 'bg-amber-500/15 text-amber-300 border-amber-500/40 hover:bg-amber-500/25'
                    : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/25'
                }`}
              >
                <span className="w-2 h-2 rounded-full bg-current" />
                <span>{p.name}</span>
              </button>
            ))}
          </div>
        </div>

        {/* Form */}
        <form onSubmit={handleRunSimulation} className="space-y-3 pt-2">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-bold uppercase text-slate-400 mb-1">
                Sender (From)
              </label>
              <input
                type="text"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder="e.g. security@company.com"
                className="w-full bg-slate-950/80 border border-slate-800 rounded-xl px-3 py-2 text-xs font-mono text-slate-200 focus:bg-slate-950 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-bold uppercase text-slate-400 mb-1">
                Email Subject
              </label>
              <input
                type="text"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="e.g. Action Required: Password Reset"
                className="w-full bg-slate-950/80 border border-slate-800 rounded-xl px-3 py-2 text-xs font-semibold text-white focus:bg-slate-950 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-[11px] font-bold uppercase text-slate-400 mb-1">
              Email Message Content
            </label>
            <textarea
              rows={4}
              value={bodyPlain}
              onChange={(e) => setBodyPlain(e.target.value)}
              placeholder="Paste email text or enter test lure..."
              className="w-full bg-slate-950/80 border border-slate-800 rounded-xl p-3 text-xs font-mono text-slate-200 focus:bg-slate-950 focus:border-cyan-500 focus:outline-none resize-y"
            />
          </div>

          <div className="pt-3 flex justify-end gap-2 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-semibold text-slate-400 hover:text-white hover:bg-slate-800 rounded-xl transition cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isLoading}
              className="px-5 py-2 text-xs font-bold text-white bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 rounded-xl shadow-lg shadow-blue-600/30 transition flex items-center gap-2 disabled:opacity-50 cursor-pointer"
            >
              {isLoading ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-300" />
                  <span>Scanning Message with AI...</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 fill-current text-cyan-300" />
                  <span>Run Safety Analysis</span>
                </>
              )}
            </button>
          </div>
        </form>

      </div>
    </div>
  );
};
