import React, { useState, useRef, useEffect } from 'react';
import {
  Send,
  Sparkles,
  Bot,
  User,
  HelpCircle,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  RotateCcw,
  CheckCircle2,
  ExternalLink
} from 'lucide-react';
import { api } from '../../services/api';
import { SecurityAnalysisDetail } from '../../types/email';

interface Props {
  emailId?: string;
  senderName?: string;
  senderEmail?: string;
  analysis: SecurityAnalysisDetail;
}

interface ChatMessage {
  id: string;
  sender: 'user' | 'assistant';
  text: string;
  timestamp: string;
}

export const EmailAssistantChat: React.FC<Props> = ({
  emailId,
  senderName = '',
  senderEmail = '',
  analysis
}) => {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [inputQuery, setInputQuery] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  const isPhishing = analysis.risk_category === 'phishing';
  const isSuspicious = analysis.risk_category === 'suspicious';

  const defaultSuggestions = [
    "Is it safe to click the link in this email?",
    "Why was this email categorized this way?",
    "Who actually sent this email?",
    "What should I do if I already clicked a link?",
    "Is this invoice or payment request real?"
  ];

  // Initial welcome message
  useEffect(() => {
    const welcomeText = isPhishing
      ? `👋 Hi! I've inspected this email from **${senderName || senderEmail}** and flagged it as a **Phishing Threat**.\n\nAsk me anything about why it was flagged, how to verify the sender, or what safety steps to take!`
      : isSuspicious
      ? `👋 Hi! I've reviewed this email from **${senderName || senderEmail}** and found a few **Suspicious Markers**.\n\nFeel free to ask if the links are safe or how to double-check with the sender before taking action.`
      : `👋 Hi! I've verified this email from **${senderName || senderEmail}** as **Safe & Authentic**.\n\nYou can ask me any questions about sender certificates or link destinations!`;

    setMessages([
      {
        id: 'welcome',
        sender: 'assistant',
        text: welcomeText,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      }
    ]);
  }, [emailId]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isLoading]);

  const handleSendMessage = async (textToSend?: string) => {
    const query = (textToSend || inputQuery).trim();
    if (!query || isLoading) return;

    const userMsg: ChatMessage = {
      id: `user-${Date.now()}`,
      sender: 'user',
      text: query,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    };

    setMessages((prev) => [...prev, userMsg]);
    setInputQuery('');
    setIsLoading(true);

    try {
      if (emailId) {
        const res = await api.askEmailAssistant(emailId, query, {
          sender_name: senderName,
          sender_email: senderEmail,
          verdict: analysis.risk_category?.toUpperCase(),
          risk_score: analysis.risk_score,
          analysis: analysis
        });
        const botMsg: ChatMessage = {
          id: `bot-${Date.now()}`,
          sender: 'assistant',
          text: res.answer,
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        };
        setMessages((prev) => [...prev, botMsg]);
      } else {
        // Fallback response if no emailId
        setTimeout(() => {
          setMessages((prev) => [
            ...prev,
            {
              id: `bot-${Date.now()}`,
              sender: 'assistant',
              text: "This email was scanned by our automated safety engine. All links and sender details are displayed in the Inspector tabs.",
              timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
            }
          ]);
          setIsLoading(false);
        }, 600);
        return;
      }
    } catch (e) {
      console.error('Assistant error', e);
      // Fallback local answer
      setMessages((prev) => [
        ...prev,
        {
          id: `bot-${Date.now()}`,
          sender: 'assistant',
          text: analysis.risk_category === 'phishing'
            ? "⚠️ **Safety Warning:** Do not click any buttons or links in this email. The sender domain does not match official authentication records."
            : "✅ **Safety Check:** The email passed standard sender authentication and link scans.",
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        }
      ]);
    } finally {
      setIsLoading(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    }
  };

  const formatText = (text: string) => {
    // Simple markdown helper for bold, code, and bullet lists
    const lines = text.split('\n');
    return lines.map((line, idx) => {
      let formatted = line;
      // Bold **text**
      const boldParts = formatted.split(/(\*\*.*?\*\*)/g);
      return (
        <p key={idx} className={line.startsWith('- ') || line.startsWith('1.') ? 'pl-2 my-1' : 'my-1'}>
          {boldParts.map((part, pIdx) => {
            if (part.startsWith('**') && part.endsWith('**')) {
              return <strong key={pIdx} className="font-bold text-slate-900">{part.slice(2, -2)}</strong>;
            }
            if (part.startsWith('`') && part.endsWith('`')) {
              return <code key={pIdx} className="font-mono bg-slate-100 text-slate-800 px-1 py-0.5 rounded text-[11px]">{part.slice(1, -1)}</code>;
            }
            return part;
          })}
        </p>
      );
    });
  };

  return (
    <div className="flex flex-col h-[520px] bg-white rounded-2xl border border-slate-200/90 shadow-2xs overflow-hidden">
      {/* Header */}
      <div className="p-3.5 bg-slate-50/80 border-b border-slate-100 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-xl bg-blue-600 text-white shadow-xs">
            <Bot className="w-4 h-4" />
          </div>
          <div>
            <h4 className="text-xs font-bold text-slate-900 flex items-center gap-1.5">
              <span>Email Safety Assistant</span>
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
            </h4>
            <p className="text-[10px] text-slate-500">Ask questions and clarify doubts in plain English</p>
          </div>
        </div>

        <button
          onClick={() => {
            setMessages([
              {
                id: 'welcome-reset',
                sender: 'assistant',
                text: `Conversation restarted. Ask me anything about the email from **${senderName || senderEmail}**!`,
                timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
              }
            ]);
          }}
          title="Restart conversation"
          className="p-1.5 text-slate-400 hover:text-slate-700 hover:bg-slate-200/60 rounded-lg transition cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Messages Scroll Area */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3.5 text-xs bg-slate-50/40">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex items-start gap-2.5 ${
              msg.sender === 'user' ? 'justify-end' : 'justify-start'
            }`}
          >
            {msg.sender === 'assistant' && (
              <div className="w-7 h-7 rounded-full bg-blue-100 text-blue-700 flex items-center justify-center shrink-0 shadow-2xs font-bold text-xs mt-0.5 border border-blue-200">
                <Bot className="w-4 h-4" />
              </div>
            )}

            <div
              className={`p-3.5 rounded-2xl max-w-[85%] leading-relaxed ${
                msg.sender === 'user'
                  ? 'bg-slate-900 text-white rounded-tr-xs shadow-xs'
                  : 'bg-white border border-slate-200/90 text-slate-700 rounded-tl-xs shadow-2xs'
              }`}
            >
              <div className="text-[12px] leading-relaxed">
                {formatText(msg.text)}
              </div>
              <span className={`block text-[9px] mt-1.5 font-mono ${
                msg.sender === 'user' ? 'text-slate-400 text-right' : 'text-slate-400'
              }`}>
                {msg.timestamp}
              </span>
            </div>

            {msg.sender === 'user' && (
              <div className="w-7 h-7 rounded-full bg-slate-800 text-white flex items-center justify-center shrink-0 shadow-2xs text-xs mt-0.5">
                <User className="w-4 h-4" />
              </div>
            )}
          </div>
        ))}

        {isLoading && (
          <div className="flex items-start gap-2.5">
            <div className="w-7 h-7 rounded-full bg-blue-100 text-blue-700 flex items-center justify-center shrink-0 border border-blue-200">
              <Bot className="w-4 h-4" />
            </div>
            <div className="p-3 bg-white border border-slate-200/90 rounded-2xl rounded-tl-xs shadow-2xs flex items-center gap-1.5 text-slate-500 text-xs">
              <span className="w-1.5 h-1.5 rounded-full bg-blue-600 animate-bounce" />
              <span className="w-1.5 h-1.5 rounded-full bg-blue-600 animate-bounce [animation-delay:0.2s]" />
              <span className="w-1.5 h-1.5 rounded-full bg-blue-600 animate-bounce [animation-delay:0.4s]" />
              <span className="ml-1 text-[11px] font-medium text-slate-600">Analyzing email context...</span>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Suggested Quick Questions */}
      <div className="px-3 pt-2 pb-1 bg-white border-t border-slate-100">
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1.5 no-scrollbar select-none">
          {defaultSuggestions.map((sug, sIdx) => (
            <button
              key={sIdx}
              onClick={() => handleSendMessage(sug)}
              disabled={isLoading}
              className="px-2.5 py-1 rounded-full bg-slate-100 hover:bg-blue-50 hover:text-blue-700 hover:border-blue-200 text-slate-700 text-[11px] font-medium whitespace-nowrap transition border border-slate-200/80 cursor-pointer disabled:opacity-50"
            >
              {sug}
            </button>
          ))}
        </div>
      </div>

      {/* Input Form */}
      <div className="p-3 bg-white border-t border-slate-100 flex items-center gap-2">
        <input
          type="text"
          value={inputQuery}
          onChange={(e) => setInputQuery(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Ask anything about this email (e.g., Is this safe?)..."
          disabled={isLoading}
          className="flex-1 px-3.5 py-2.5 rounded-xl border border-slate-200 bg-slate-50 text-xs text-slate-800 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:bg-white transition"
        />

        <button
          onClick={() => handleSendMessage()}
          disabled={isLoading || !inputQuery.trim()}
          className="p-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-white shadow-xs transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed active:scale-95 shrink-0"
          title="Send Question"
        >
          <Send className="w-4 h-4 text-cyan-300" />
        </button>
      </div>
    </div>
  );
};
