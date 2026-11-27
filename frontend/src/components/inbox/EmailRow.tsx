import React, { useState } from 'react';
import { Mail, MailOpen, Star, Paperclip } from 'lucide-react';
import { EmailListItem } from '../../types/email';
import { SecurityBadge } from './SecurityBadge';

interface Props {
  email: EmailListItem;
  isSelected: boolean;
  onSelect: (id: string) => void;
}

export const EmailRow: React.FC<Props> = ({ email, isSelected, onSelect }) => {
  const [isStarred, setIsStarred] = useState(false);

  const formattedDate = (dateStr: string) => {
    if (!dateStr) return '';
    try {
      const d = new Date(dateStr);
      return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    } catch {
      return '';
    }
  };

  return (
    <div
      onClick={() => onSelect(email.id)}
      className={`group flex items-center px-4 py-3.5 border-b border-slate-100/90 cursor-pointer transition-all duration-150 select-none ${
        isSelected
          ? 'bg-blue-50/90 border-blue-200/90 shadow-2xs z-10'
          : email.is_unread
          ? 'bg-white hover:bg-slate-50/90'
          : 'bg-white/70 hover:bg-slate-50/90'
      }`}
    >
      {/* Left Icons: Mail Envelope & Star */}
      <div className="flex items-center gap-2.5 mr-3 shrink-0">
        <Mail className={`w-4 h-4 transition ${email.is_unread ? 'text-blue-600 fill-blue-100' : 'text-slate-400 group-hover:text-blue-500'}`} />
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            setIsStarred(!isStarred);
          }}
          className="text-slate-300 hover:text-amber-400 transition cursor-pointer"
        >
          <Star className={`w-4 h-4 ${isStarred ? 'text-amber-400 fill-amber-400' : ''}`} />
        </button>
      </div>

      {/* Sender Name */}
      <div className="w-40 sm:w-48 md:w-56 shrink-0 pr-2">
        <span
          className={`text-xs truncate block ${
            email.is_unread ? 'font-bold text-slate-900' : 'font-medium text-slate-700'
          }`}
        >
          {email.sender_name || email.sender_email}
        </span>
      </div>

      {/* Subject + Snippet */}
      <div className="min-w-0 flex-1 flex items-baseline gap-1.5 pr-4 overflow-hidden">
        <span
          className={`text-xs truncate shrink-0 max-w-[55%] ${
            email.is_unread ? 'font-bold text-slate-900' : 'font-semibold text-slate-800'
          }`}
        >
          {email.subject || '(No Subject)'}
        </span>
        <span className="text-slate-300 text-xs shrink-0">-</span>
        <span className="text-xs text-slate-500 font-normal truncate">
          {email.snippet}
        </span>
      </div>

      {/* Right Side: Paperclip + Security Badge + Date */}
      <div className="flex items-center gap-2.5 sm:gap-3 shrink-0 ml-auto">
        {email.has_attachments && (
          <Paperclip className="w-3.5 h-3.5 text-slate-400" />
        )}

        {/* Security Badge */}
        <SecurityBadge
          category={email.risk_category}
          score={email.risk_score}
          size="sm"
        />

        {/* Date */}
        <span className="text-[11px] text-slate-400 font-normal w-14 text-right">
          {formattedDate(email.received_at)}
        </span>
      </div>
    </div>
  );
};
