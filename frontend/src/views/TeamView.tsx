import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { ArrowUpRight, GraduationCap, Linkedin, ShieldCheck } from 'lucide-react';

interface TeamMember {
  id: string;
  name: string;
  initials: string;
  photo: string;
  linkedinUrl?: string;
  accent: string;
}

const TEAM_MEMBERS: TeamMember[] = [
  {
    id: 'GM-01',
    name: 'Moodavath Vishnu Vardhan',
    initials: 'MV',
    photo: '/team/vishnu.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/moodavath-vishnu-vardhan/',
    accent: 'from-blue-600 via-blue-700 to-indigo-700',
  },
  {
    id: 'GM-02',
    name: 'Gajawada Akshith',
    initials: 'GA',
    photo: '/team/akshith.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/gajawadaakshith/',
    accent: 'from-slate-800 via-slate-900 to-black',
  },
  {
    id: 'GM-03',
    name: 'Kamarapu Naminesh',
    initials: 'KN',
    photo: '/team/naminesh.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/kamarapu-naminesh-a8b69a360/',
    accent: 'from-emerald-600 via-teal-600 to-cyan-700',
  },
  {
    id: 'GM-04',
    name: 'B Nagaraju',
    initials: 'BN',
    photo: '/team/nagaraju.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/b-nagaraju/',
    accent: 'from-violet-600 via-purple-600 to-indigo-700',
  },
  {
    id: 'GM-05',
    name: 'A Vivek Vardhan',
    initials: 'AV',
    photo: '/team/vivek.jpg',
    accent: 'from-amber-500 via-orange-600 to-rose-600',
  },
];

const MemberAvatar: React.FC<{ member: TeamMember }> = ({ member }) => {
  const [imgFailed, setImgFailed] = useState(false);

  if (imgFailed) {
    return (
      <div
        className={`w-24 h-24 rounded-[28px] bg-gradient-to-br ${member.accent} text-white flex items-center justify-center text-2xl font-bold tracking-tight shadow-md ring-1 ring-black/5`}
      >
        {member.initials}
      </div>
    );
  }

  return (
    <img
      src={member.photo}
      alt={member.name}
      onError={() => setImgFailed(true)}
      className="w-24 h-24 rounded-[28px] object-cover bg-slate-100 shadow-md ring-1 ring-black/5"
    />
  );
};

export const TeamView: React.FC = () => {
  return (
    <div className="relative space-y-10 pb-16 pt-2">
      {/* Subtle Apple-style ambient background glow */}
      <div className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
        <div className="absolute -top-24 left-1/2 -translate-x-1/2 w-[720px] h-[340px] rounded-full bg-gradient-to-r from-blue-100/60 via-indigo-100/45 to-emerald-100/50 blur-3xl opacity-80" />
      </div>

      {/* Hero Header */}
      <motion.section
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
        className="text-center max-w-2xl mx-auto space-y-4 pt-2"
      >
        <div className="inline-flex items-center gap-2 px-3.5 py-1 rounded-full bg-white/80 backdrop-blur-md border border-slate-200/80 shadow-2xs text-[11px] font-semibold text-slate-600 tracking-wide">
          <ShieldCheck className="w-3.5 h-3.5 text-blue-600" />
          <span>GuardMail Engineering</span>
        </div>

        <h1 className="text-4xl sm:text-5xl font-extrabold tracking-tight text-slate-950 leading-[1.08]">
          The minds behind{' '}
          <span className="bg-gradient-to-r from-slate-950 via-blue-700 to-indigo-600 bg-clip-text text-transparent">
            GuardMail.
          </span>
        </h1>

        <p className="text-sm sm:text-base text-slate-500 leading-relaxed font-medium">
          Designed and engineered for real-time zero-trust phishing defense.
        </p>
      </motion.section>

      {/* KMIT Project School Spotlight */}
      <motion.div
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
      >
        <a
          href="https://ps.kmitonline.com/student"
          target="_blank"
          rel="noopener noreferrer"
          className="group block bg-white/80 backdrop-blur-xl hover:bg-white border border-slate-200/80 hover:border-slate-300 rounded-[32px] p-6 sm:p-7 shadow-[0_8px_30px_rgba(15,23,42,0.04)] hover:shadow-[0_20px_50px_rgba(15,23,42,0.08)] transition duration-300"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-6">
            <div className="flex items-center gap-5">
              <div className="w-16 h-16 sm:w-18 sm:h-18 rounded-[22px] bg-white border border-slate-200/80 p-2.5 flex items-center justify-center shrink-0 shadow-xs group-hover:scale-105 transition duration-300">
                <img
                  src="/kmit-ps-logo.png"
                  alt="KMIT Project School Logo"
                  className="w-full h-full object-contain"
                />
              </div>
              <div className="space-y-1">
                <div className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-blue-600">
                  <GraduationCap className="w-3.5 h-3.5" />
                  <span>Project School</span>
                </div>
                <h2 className="text-xl font-extrabold text-slate-950 tracking-tight">
                  KMIT Project School
                </h2>
                <p className="text-xs sm:text-sm text-slate-500 max-w-xl leading-relaxed">
                  Built under the KMIT Project School initiative — real-world engineering on industry-grade security systems.
                </p>
              </div>
            </div>

            <div className="inline-flex items-center gap-2 px-4 py-2.5 rounded-full bg-slate-950 group-hover:bg-blue-600 text-white text-xs font-semibold transition duration-200 self-start sm:self-center shrink-0 shadow-xs">
              <span>Student Portal</span>
              <ArrowUpRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-transform" />
            </div>
          </div>
        </a>
      </motion.div>

      {/* Developer Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
        {TEAM_MEMBERS.map((member, index) => (
          <motion.div
            key={member.id}
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{
              duration: 0.45,
              delay: 0.12 + index * 0.06,
              ease: [0.22, 1, 0.36, 1],
            }}
            className="group bg-white/85 backdrop-blur-xl border border-slate-200/80 rounded-[32px] p-7 shadow-[0_8px_30px_rgba(15,23,42,0.04)] hover:shadow-[0_24px_60px_rgba(15,23,42,0.09)] hover:-translate-y-1 transition duration-300 flex flex-col justify-between gap-7"
          >
            <div className="space-y-5">
              <div className="flex items-start justify-between gap-3">
                <div className="group-hover:scale-[1.03] transition duration-300">
                  <MemberAvatar member={member} />
                </div>
                <span className="px-3 py-1 rounded-full bg-slate-100/90 border border-slate-200/70 text-slate-600 text-[11px] font-mono font-semibold">
                  {member.id}
                </span>
              </div>

              <h3 className="text-xl font-bold text-slate-950 tracking-tight leading-snug">
                {member.name}
              </h3>
            </div>

            <div className="pt-4 border-t border-slate-100 flex items-center justify-between">
              {member.linkedinUrl ? (
                <a
                  href={member.linkedinUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="w-full inline-flex items-center justify-between px-4 py-2.5 rounded-2xl bg-slate-50 hover:bg-[#0A66C2] text-slate-800 hover:text-white border border-slate-200/70 hover:border-[#0A66C2] text-xs font-semibold transition duration-200"
                >
                  <span className="inline-flex items-center gap-2">
                    <Linkedin className="w-4 h-4 text-[#0A66C2] group-hover:text-current transition-colors" />
                    <span>LinkedIn Profile</span>
                  </span>
                  <ArrowUpRight className="w-3.5 h-3.5 opacity-70" />
                </a>
              ) : (
                <div className="w-full inline-flex items-center justify-center px-4 py-2.5 rounded-2xl bg-slate-50 border border-slate-200/70 text-slate-500 text-xs font-semibold">
                  GuardMail Core Team
                </div>
              )}
            </div>
          </motion.div>
        ))}
      </div>
    </div>
  );
};
