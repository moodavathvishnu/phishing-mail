import React, { useState } from 'react';
import { ExternalLink, GraduationCap, Linkedin, ShieldCheck, Users } from 'lucide-react';

interface TeamMember {
  id: string;
  name: string;
  initials: string;
  role: string;
  photo: string;
  linkedinUrl?: string;
  accent: string;
}

const TEAM_MEMBERS: TeamMember[] = [
  {
    id: 'GM-01',
    name: 'Moodavath Vishnu Vardhan',
    initials: 'MV',
    role: 'Lead Architect & Full-Stack AI Engineer',
    photo: '/team/vishnu.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/moodavath-vishnu-vardhan/',
    accent: 'from-blue-600 to-indigo-600',
  },
  {
    id: 'GM-02',
    name: 'Gajawada Akshith',
    initials: 'GA',
    role: 'ML & Threat Detection Engineer',
    photo: '/team/akshith.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/gajawadaakshith/',
    accent: 'from-slate-800 to-slate-950',
  },
  {
    id: 'GM-03',
    name: 'Kamarapu Naminesh',
    initials: 'KN',
    role: 'Backend & Security Pipeline Developer',
    photo: '/team/naminesh.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/kamarapu-naminesh-a8b69a360/',
    accent: 'from-emerald-600 to-teal-700',
  },
  {
    id: 'GM-04',
    name: 'B Nagaraju',
    initials: 'BN',
    role: 'Frontend & Systems Engineer',
    photo: '/team/nagaraju.jpg',
    linkedinUrl: 'https://www.linkedin.com/in/b-nagaraju/',
    accent: 'from-violet-600 to-purple-700',
  },
  {
    id: 'GM-05',
    name: 'Vivek Vardhan',
    initials: 'VV',
    role: 'Security Research & QA Engineer',
    photo: '/team/vivek.jpg',
    accent: 'from-amber-600 to-orange-600',
  },
];

const MemberAvatar: React.FC<{ member: TeamMember }> = ({ member }) => {
  const [imgFailed, setImgFailed] = useState(false);

  if (imgFailed) {
    return (
      <div
        className={`w-24 h-24 rounded-3xl bg-gradient-to-br ${member.accent} text-white flex items-center justify-center text-2xl font-extrabold tracking-tight shadow-sm ring-4 ring-slate-100`}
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
      className="w-24 h-24 rounded-3xl object-cover bg-slate-100 shadow-sm ring-4 ring-slate-100"
    />
  );
};

export const TeamView: React.FC = () => {
  return (
    <div className="space-y-8 pb-12">
      {/* Header Banner */}
      <div className="bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-8 shadow-2xs flex flex-col md:flex-row md:items-center md:justify-between gap-6">
        <div className="space-y-2.5 max-w-2xl">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-50 border border-blue-200/80 text-blue-700 text-[11px] font-bold uppercase tracking-wider">
            <Users className="w-3.5 h-3.5" />
            <span>Engineering Team</span>
          </div>
          <h1 className="text-2xl sm:text-4xl font-extrabold text-slate-950 tracking-tight">
            Meet the GuardMail Dev Team
          </h1>
          <p className="text-sm text-slate-600 leading-relaxed">
            The engineers behind GuardMail’s 10-stage neural-agentic phishing detection pipeline, real-time Gmail OAuth defense, and zero-trust threat lab.
          </p>
        </div>

        <div className="inline-flex items-center gap-2 px-4 py-2.5 rounded-2xl bg-slate-50 border border-slate-200/80 text-xs font-semibold text-slate-700 shrink-0 self-start md:self-center">
          <ShieldCheck className="w-4 h-4 text-emerald-600" />
          <span>5 Core Contributors</span>
        </div>
      </div>

      {/* KMIT Project School Card */}
      <a
        href="https://ps.kmitonline.com/student"
        target="_blank"
        rel="noopener noreferrer"
        className="group block bg-white hover:bg-slate-50/70 border border-slate-200/90 hover:border-blue-300 rounded-3xl p-5 sm:p-6 shadow-2xs transition"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-5">
          <div className="flex items-center gap-4">
            <div className="w-16 h-16 rounded-2xl bg-white border border-slate-200 p-2 flex items-center justify-center shrink-0 shadow-2xs">
              <img
                src="/kmit-ps-logo.png"
                alt="KMIT Project School Logo"
                className="w-full h-full object-contain"
              />
            </div>
            <div className="space-y-1">
              <div className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-blue-600">
                <GraduationCap className="w-3.5 h-3.5" />
                <span>Academic &amp; Industry Program</span>
              </div>
              <h2 className="text-lg font-extrabold text-slate-950 tracking-tight group-hover:text-blue-700 transition">
                KMIT Project School
              </h2>
              <p className="text-xs sm:text-sm text-slate-500 max-w-2xl">
                Developed under Project School — equipping students with practical, real-world engineering experience on industry-relevant projects.
              </p>
            </div>
          </div>

          <div className="inline-flex items-center gap-2 px-4 py-2 rounded-full bg-slate-950 group-hover:bg-blue-600 text-white text-xs font-bold transition self-start sm:self-center shrink-0">
            <span>ps.kmitonline.com/student</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </div>
        </div>
      </a>

      {/* Developer Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
        {TEAM_MEMBERS.map((member) => (
          <div
            key={member.id}
            className="bg-white border border-slate-200/90 rounded-3xl p-6 shadow-2xs hover:shadow-md hover:-translate-y-0.5 transition duration-200 flex flex-col justify-between gap-5"
          >
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <MemberAvatar member={member} />
                <span className="px-2.5 py-1 rounded-full bg-slate-100 border border-slate-200 text-slate-700 text-[11px] font-mono font-bold">
                  ID: {member.id}
                </span>
              </div>

              <div className="space-y-1">
                <h3 className="text-lg font-extrabold text-slate-950 tracking-tight">
                  {member.name}
                </h3>
                <p className="text-xs font-semibold text-slate-500">
                  {member.role}
                </p>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-100 flex items-center justify-between">
              {member.linkedinUrl ? (
                <a
                  href={member.linkedinUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full bg-[#0A66C2]/10 hover:bg-[#0A66C2] text-[#0A66C2] hover:text-white text-xs font-bold transition"
                >
                  <Linkedin className="w-3.5 h-3.5" />
                  <span>LinkedIn Profile</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-slate-100 text-slate-500 text-xs font-semibold">
                  GuardMail Core Team
                </span>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
