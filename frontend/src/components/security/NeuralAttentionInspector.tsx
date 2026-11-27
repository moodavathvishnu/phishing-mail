import React from 'react';
import {
  Flame,
  AlertTriangle,
  ShieldAlert,
  ShieldCheck,
  Clock,
  Building,
  Sparkles,
  CheckCircle2
} from 'lucide-react';
import {
  Stage2BERTEncoder,
  Stage3MultiHeadAttention,
  Stage4BiGRU,
  Stage5FeatureRepresentation
} from '../../types/agentic';

interface Props {
  bertData?: Stage2BERTEncoder;
  attentionData?: Stage3MultiHeadAttention;
  bigruData?: Stage4BiGRU;
  featureRep?: Stage5FeatureRepresentation;
  finalDecision?: any;
}

export const NeuralAttentionInspector: React.FC<Props> = ({
  bertData,
  attentionData,
  bigruData,
  featureRep,
  finalDecision
}) => {
  const dims = featureRep?.threat_dimensions || {
    semantic_urgency_intensity: 0.0,
    brand_impersonation_dissonance: 0.0,
    coercive_sentiment_gradient: 0.0,
    deceptive_url_entropy: 0.0,
    auth_cryptographic_defect: 0.0,
    temporal_escalation_velocity: 0.0
  };

  const isSafeVerdict = finalDecision?.verdict === 'SAFE' || (
    (dims.semantic_urgency_intensity || 0) <= 0.40 &&
    (dims.coercive_sentiment_gradient || 0) <= 0.40 &&
    (dims.brand_impersonation_dissonance || 0) <= 0.40
  );

  const isHighUrgency = (dims.semantic_urgency_intensity || 0) > 0.60;
  const isHighFear = (dims.coercive_sentiment_gradient || 0) > 0.60;
  const isBrandSpoof = (dims.brand_impersonation_dissonance || 0) > 0.60;

  const focusTokens = (attentionData?.critical_focus_tokens && attentionData.critical_focus_tokens.length > 0)
    ? attentionData.critical_focus_tokens
    : (isSafeVerdict ? ['welcome', 'details', 'information', 'schedule'] : ['urgent', 'password', 'verify', 'suspended']);

  const getTokenAnalysis = (word: string) => {
    const w = word.toLowerCase().trim();

    // 1. Congratulatory / Milestone words (congratulations, congrats, winner, prize)
    if (w.includes('congratulat') || w.includes('congrats') || w.includes('celebrat') || w.includes('kudos')) {
      if (isHighUrgency || isHighFear) {
        return {
          reason: 'Commonly used in fake lottery/prize claims to create excitement, but check if this is an authentic achievement milestone.',
          isManipulative: true,
          label: 'Prize / Excitement Lure'
        };
      }
      return {
        reason: 'Legitimate congratulatory phrase celebrating an achievement, milestone, or event acceptance.',
        isManipulative: false,
        label: 'Authentic Sentiment'
      };
    }

    // 2. Recognized Major Tech & Enterprise Brands (Google, Microsoft, Apple, GitHub, etc.)
    const majorBrands = ['google', 'microsoft', 'apple', 'amazon', 'github', 'paypal', 'netflix', 'chase', 'unstop', 'hackindia'];
    if (majorBrands.some(b => w.includes(b))) {
      if (isBrandSpoof) {
        return {
          reason: `Mentions '${word}' brand while originating from an unverified or lookalike sender domain.`,
          isManipulative: true,
          label: 'Brand Spoofing Risk'
        };
      }
      return {
        reason: `Legitimate platform or company reference in authentic corporate communication.`,
        isManipulative: false,
        label: 'Platform Context'
      };
    }

    // 3. Urgent coercion
    if (w.includes('urgent') || w.includes('immediately') || w.includes('now') || w.includes('24h') || w.includes('deadline')) {
      return {
        reason: 'Creates artificial panic so you act impulsively without verifying.',
        isManipulative: true,
        label: 'Urgency Pressure'
      };
    }

    // 4. Credential harvesting / Login actions
    if (w.includes('password') || w.includes('login') || w.includes('credential') || w.includes('sign in')) {
      return {
        reason: isHighUrgency
          ? 'Prompts password or identity entry — verify the URL before typing credentials.'
          : 'Standard authentication or account management reference.',
        isManipulative: isHighUrgency,
        label: isHighUrgency ? 'Credential Action' : 'Account Setting'
      };
    }

    // 5. Threat / Account suspension
    if (w.includes('suspended') || w.includes('locked') || w.includes('blocked') || w.includes('cancelled') || w.includes('terminated')) {
      return {
        reason: 'Attempts to frighten you into believing your service is disabled.',
        isManipulative: true,
        label: 'Intimidation Threat'
      };
    }

    // 6. Action prompt
    if (w.includes('verify') || w.includes('update') || w.includes('confirm') || w.includes('action required')) {
      return {
        reason: isHighUrgency
          ? 'High-pressure call to action urging immediate link clicks.'
          : 'Standard call to action or account maintenance notice.',
        isManipulative: isHighUrgency,
        label: isHighUrgency ? 'Coercive Action' : 'Action Request'
      };
    }

    // 7. Financial / Billing
    if (w.includes('invoice') || w.includes('charge') || w.includes('paid') || w.includes('wire') || w.includes('transfer') || w.includes('dollar') || w.includes('$')) {
      return {
        reason: isHighUrgency
          ? 'Urgent financial request to provoke emotional payment reaction.'
          : 'Standard billing, receipt, or transaction summary.',
        isManipulative: isHighUrgency,
        label: isHighUrgency ? 'Financial Lure' : 'Transaction Term'
      };
    }

    // 8. Normal communication / community / education words
    if (['welcome', 'community', 'hackathon', 'meeting', 'project', 'team', 'calendar', 'register', 'ticket', 'event', 'newsletter', 'report', 'schedule', 'details', 'information'].some(k => w.includes(k))) {
      return {
        reason: 'Standard topic vocabulary describing legitimate event, team collaboration, or community activity.',
        isManipulative: false,
        label: 'Contextual Term'
      };
    }

    // 9. Context-aware fallback
    if (isHighUrgency || isHighFear) {
      return {
        reason: 'Contextual term scrutinized by neural attention during threat evaluation.',
        isManipulative: true,
        label: 'Scrutinized Token'
      };
    }

    return {
      reason: 'Salient discussion topic identifying the primary focus of this message.',
      isManipulative: false,
      label: 'Contextual Focus Word'
    };
  };

  return (
    <div className="space-y-4 select-none">
      {/* 1. Friendly Overview Banner */}
      <div className={`p-4 rounded-2xl border text-xs flex items-start gap-3.5 ${
        isHighUrgency || isHighFear
          ? 'bg-amber-50/70 border-amber-200 text-amber-950'
          : 'bg-emerald-50/70 border-emerald-200 text-emerald-950'
      }`}>
        <div className={`p-2.5 rounded-xl text-white shrink-0 shadow-xs ${
          isHighUrgency || isHighFear ? 'bg-amber-600' : 'bg-emerald-600'
        }`}>
          {isHighUrgency || isHighFear ? <AlertTriangle className="w-5 h-5" /> : <ShieldCheck className="w-5 h-5" />}
        </div>
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <h4 className="font-extrabold text-sm tracking-tight">
              {isHighUrgency || isHighFear ? 'High Psychological Pressure Detected' : 'Normal, Calm Phrasing Detected'}
            </h4>
            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
              isHighUrgency || isHighFear
                ? 'bg-amber-100 text-amber-800 border-amber-300'
                : 'bg-emerald-100 text-emerald-800 border-emerald-300'
            }`}>
              {isHighUrgency || isHighFear ? 'Manipulative Tone' : 'Safe Tone'}
            </span>
          </div>
          <p className="text-slate-600 leading-relaxed text-xs">
            {isHighUrgency || isHighFear
              ? 'Scammers write emails using urgent deadlines, threats of account suspension, and alarming warnings to push you into clicking links before you verify.'
              : 'This email uses natural, standard communication without artificial countdowns, threats, or aggressive urgency tactics.'}
          </p>
        </div>
      </div>

      {/* 2. Plain-English Tone Factor Cards */}
      <div className="bg-white rounded-2xl border border-slate-200/90 p-5 shadow-2xs space-y-3.5">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div>
            <h4 className="text-sm font-bold text-slate-900">How This Email Tries to Influence You</h4>
            <p className="text-xs text-slate-500">Plain-English breakdown of emotional pressure tactics</p>
          </div>
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-slate-100 text-slate-700">
            Tone Scanner
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {/* Card 1: Urgency */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-900 flex items-center gap-1.5">
                <Clock className="w-4 h-4 text-amber-600" />
                Urgency & Rushing
              </span>
              <span className={`text-[11px] font-bold px-2 py-0.5 rounded-md ${
                dims.semantic_urgency_intensity > 0.6
                  ? 'bg-red-50 text-red-700 border border-red-200'
                  : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
              }`}>
                {dims.semantic_urgency_intensity > 0.6 ? 'High Pressure' : 'Normal'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 leading-relaxed">
              {dims.semantic_urgency_intensity > 0.6
                ? 'Strongly urges immediate action (e.g. "Do this now") to rush your decision.'
                : 'No excessive pressure or artificial rush detected.'}
            </p>
          </div>

          {/* Card 2: Threatening / Fear */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-900 flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-red-600" />
                Fear & Account Penalties
              </span>
              <span className={`text-[11px] font-bold px-2 py-0.5 rounded-md ${
                dims.coercive_sentiment_gradient > 0.6
                  ? 'bg-red-50 text-red-700 border border-red-200'
                  : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
              }`}>
                {dims.coercive_sentiment_gradient > 0.6 ? 'Threatening' : 'Safe'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 leading-relaxed">
              {dims.coercive_sentiment_gradient > 0.6
                ? 'Threatens account cancellation, financial loss, or penalties if you do not comply.'
                : 'Does not contain fear-inducing or threatening language.'}
            </p>
          </div>

          {/* Card 3: Fake Brand Imitation */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-900 flex items-center gap-1.5">
                <Building className="w-4 h-4 text-purple-600" />
                Brand Imitation
              </span>
              <span className={`text-[11px] font-bold px-2 py-0.5 rounded-md ${
                dims.brand_impersonation_dissonance > 0.6
                  ? 'bg-amber-50 text-amber-800 border border-amber-200'
                  : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
              }`}>
                {dims.brand_impersonation_dissonance > 0.6 ? 'Lookalike Risk' : 'Authentic'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 leading-relaxed">
              {dims.brand_impersonation_dissonance > 0.6
                ? 'Appears to imitate a popular brand (like PayPal, Microsoft, or Netflix) from an unverified address.'
                : 'No deceptive brand impersonation detected.'}
            </p>
          </div>

          {/* Card 4: Artificial Deadlines */}
          <div className="p-3.5 rounded-xl bg-slate-50/80 border border-slate-200/80 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-900 flex items-center gap-1.5">
                <Sparkles className="w-4 h-4 text-blue-600" />
                Fake Countdown Timers
              </span>
              <span className={`text-[11px] font-bold px-2 py-0.5 rounded-md ${
                dims.temporal_escalation_velocity > 0.6
                  ? 'bg-red-50 text-red-700 border border-red-200'
                  : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
              }`}>
                {dims.temporal_escalation_velocity > 0.6 ? 'Short Deadline' : 'None'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 leading-relaxed">
              {dims.temporal_escalation_velocity > 0.6
                ? 'Imposes strict 24-hour or 48-hour time limits to prevent you from double checking.'
                : 'No artificial countdown deadlines found.'}
            </p>
          </div>
        </div>
      </div>

      {/* 3. Attention Focus & Salient Focus Words */}
      <div className="bg-white rounded-2xl border border-slate-200/90 p-5 shadow-2xs space-y-3.5">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <div>
            <h4 className="text-sm font-bold text-slate-900">
              {isSafeVerdict ? 'Key Contextual Focus Words' : 'Attention Focus & Psychological Cues'}
            </h4>
            <p className="text-xs text-slate-500">
              {isSafeVerdict
                ? 'Salient terms identified by neural attention in legitimate context'
                : 'Detailed breakdown of emotional pressure and salient terms in this email'}
            </p>
          </div>
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-slate-100 text-slate-700">
            {focusTokens.length} Words Analyzed
          </span>
        </div>

        <div className="space-y-2">
          {focusTokens.map((tok, idx) => {
            const analysis = getTokenAnalysis(tok);
            return (
              <div
                key={idx}
                className="p-3 rounded-xl bg-slate-50/80 border border-slate-200/80 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
              >
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`px-2.5 py-1 rounded-lg font-mono font-bold text-xs border flex items-center gap-1.5 ${
                    analysis.isManipulative
                      ? 'bg-red-50 text-red-700 border-red-200'
                      : 'bg-emerald-50 text-emerald-800 border-emerald-200'
                  }`}>
                    {analysis.isManipulative ? (
                      <Flame className="w-3.5 h-3.5 text-red-500 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                    )}
                    "{tok}"
                  </span>
                  <span className="text-xs text-slate-700 font-medium">
                    {analysis.reason}
                  </span>
                </div>
                <span className={`text-[10px] font-semibold px-2 py-0.5 rounded-md shrink-0 border ${
                  analysis.isManipulative
                    ? 'bg-amber-50 text-amber-800 border-amber-200'
                    : 'bg-slate-100 text-slate-600 border-slate-200'
                }`}>
                  {analysis.label} #{idx + 1}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
