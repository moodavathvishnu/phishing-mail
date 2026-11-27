import React from 'react';
import { RiskCategory } from '../../types/email';
import { ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';

interface Props {
  score: number;
  category: RiskCategory;
  confidence: string;
}

export const RiskGauge: React.FC<Props> = ({ score, category, confidence }) => {
  const normalizedScore = score > 1.0 ? score / 100 : score;
  const percentage = Math.round(normalizedScore * 100);
  
  // Circumference for radius 38 = 2 * PI * 38 ~= 238.76
  const strokeDashoffset = 238.76 - (238.76 * percentage) / 100;

  const isPhishing = category === 'phishing';
  const isSuspicious = category === 'suspicious';

  const strokeColor = isPhishing ? '#ef4444' : isSuspicious ? '#f59e0b' : '#10b981';
  const glowColor = isPhishing ? 'rgba(239, 68, 68, 0.15)' : isSuspicious ? 'rgba(245, 158, 11, 0.15)' : 'rgba(16, 185, 129, 0.15)';

  const verdictLabel = isPhishing
    ? 'Dangerous Threat'
    : isSuspicious
    ? 'Suspicious Activity'
    : 'Verified Safe';

  const humanAdvice = isPhishing
    ? 'Do NOT open links or reply to this message'
    : isSuspicious
    ? 'Review carefully before clicking links or downloading files'
    : 'Safe to open, read, and reply normally';

  const badgeTheme = isPhishing
    ? 'bg-red-50 text-red-700 border-red-200'
    : isSuspicious
    ? 'bg-amber-50 text-amber-800 border-amber-200'
    : 'bg-emerald-50 text-emerald-700 border-emerald-200';

  return (
    <div className="flex items-center gap-4 p-4 rounded-2xl border border-slate-200/90 bg-white shadow-2xs relative overflow-hidden">
      {/* Background soft ambient highlight */}
      <div
        className="absolute -right-8 -top-8 w-24 h-24 rounded-full blur-2xl opacity-20 pointer-events-none"
        style={{ backgroundColor: strokeColor }}
      />

      {/* Circular Progress Ring */}
      <div className="relative w-20 h-20 flex items-center justify-center shrink-0">
        <svg className="w-20 h-20 transform -rotate-90" viewBox="0 0 100 100">
          <circle
            cx="50"
            cy="50"
            r="38"
            stroke="#f1f5f9"
            strokeWidth="8"
            fill="transparent"
          />
          <circle
            cx="50"
            cy="50"
            r="38"
            stroke={strokeColor}
            strokeWidth="8"
            strokeDasharray="238.76"
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            style={{ filter: `drop-shadow(0 0 4px ${glowColor})` }}
            className="transition-all duration-1000 ease-out"
          />
        </svg>
        <div className="absolute flex flex-col items-center justify-center">
          <span className="text-xl font-black font-mono tracking-tight text-slate-900">{percentage}%</span>
          <span className="text-[9px] uppercase font-bold text-slate-400">Risk</span>
        </div>
      </div>

      {/* Risk Information & Human Advice */}
      <div className="flex-1 space-y-1 relative z-10">
        <div className="flex items-center gap-2">
          {isPhishing ? (
            <ShieldAlert className="w-4 h-4 text-red-600 animate-pulse" />
          ) : isSuspicious ? (
            <AlertTriangle className="w-4 h-4 text-amber-600" />
          ) : (
            <ShieldCheck className="w-4 h-4 text-emerald-600" />
          )}
          <span className="text-sm font-extrabold tracking-tight text-slate-900">
            {verdictLabel}
          </span>
          <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ml-auto ${badgeTheme}`}>
            {category.toUpperCase()}
          </span>
        </div>

        <p className="text-xs text-slate-600 font-medium leading-relaxed">
          {humanAdvice}
        </p>

        <div className="flex items-center gap-2 pt-1 text-[10px] font-mono">
          <span className="px-2 py-0.5 rounded-md bg-slate-100 border border-slate-200 text-slate-700 font-medium">
            Confidence: {confidence.toUpperCase()}
          </span>
          <span className="px-2 py-0.5 rounded-md bg-slate-100 border border-slate-200 text-slate-600 font-medium">
            Auto-Scanned
          </span>
        </div>
      </div>
    </div>
  );
};
