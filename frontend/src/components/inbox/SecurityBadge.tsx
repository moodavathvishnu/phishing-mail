import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert } from 'lucide-react';
import { RiskCategory } from '../../types/email';
import { usePreferences } from '../../context/PreferencesContext';

interface Props {
  category: RiskCategory;
  score?: number;
  size?: 'sm' | 'md' | 'lg';
  showScore?: boolean;
}

export const SecurityBadge: React.FC<Props> = ({
  category,
  score,
  size = 'md',
  showScore = true,
}) => {
  const { preferences } = usePreferences();

  // If user disabled safe badges and email is safe, hide it
  if (!preferences.showSafeBadges && category === 'safe') {
    return null;
  }

  // Convert score (0.0 to 1.0 or 0 to 100) to percentage string
  let percentStr = '';
  if (score !== undefined && !preferences.hideRiskScores) {
    const val = score <= 1.0 ? Math.round(score * 100) : Math.round(score);
    percentStr = `${val}%`;
  }

  const configs = {
    safe: {
      label: 'Verified Safe',
      shortLabel: 'Safe',
      icon: ShieldCheck,
      classes: 'bg-emerald-500/10 text-emerald-700 border-emerald-500/30 shadow-2xs',
      dotColor: 'bg-emerald-500',
    },
    suspicious: {
      label: 'Needs Review',
      shortLabel: 'Review',
      icon: AlertTriangle,
      classes: 'bg-amber-500/10 text-amber-800 border-amber-500/30 shadow-2xs',
      dotColor: 'bg-amber-500',
    },
    phishing: {
      label: 'Phishing Threat',
      shortLabel: 'Phishing',
      icon: ShieldAlert,
      classes: 'bg-red-500/10 text-red-700 border-red-500/30 shadow-2xs',
      dotColor: 'bg-red-500 animate-pulse',
    },
  };

  const config = configs[category] || configs.safe;
  const Icon = config.icon;

  const sizeClasses = {
    sm: 'text-[10.5px] py-0.5 px-2 gap-1 font-bold',
    md: 'text-xs py-0.5 px-2.5 gap-1.5 font-bold',
    lg: 'text-sm py-1.5 px-3.5 gap-2 font-black',
  };

  const iconSizes = {
    sm: 'w-3 h-3',
    md: 'w-3.5 h-3.5',
    lg: 'w-4 h-4',
  };

  const shouldDisplayScore = showScore && !preferences.hideRiskScores && Boolean(percentStr);

  return (
    <span
      className={`inline-flex items-center rounded-full border transition select-none ${config.classes} ${sizeClasses[size]}`}
    >
      <Icon className={`${iconSizes[size]} shrink-0`} />
      <span>{size === 'sm' ? config.shortLabel : config.label}</span>
      {shouldDisplayScore && (
        <span className="font-mono text-[10px] ml-0.5 px-1 py-0.1 rounded bg-black/5">
          {percentStr}
        </span>
      )}
    </span>
  );
};

