import React, { useState, useEffect } from 'react';
import { Database, Search, ShieldAlert, Sparkles, RefreshCw, Layers } from 'lucide-react';
import { api } from '../services/api';

export const ThreatIntelView: React.FC = () => {
  const [threats, setThreats] = useState<any[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [isLoading, setIsLoading] = useState(false);

  const loadThreats = async (query?: string) => {
    setIsLoading(true);
    try {
      const data = await api.getThreatIntel(query);
      setThreats(data || []);
    } catch (e) {
      console.error(e);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadThreats();
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    loadThreats(searchQuery);
  };

  return (
    <div className="h-full overflow-y-auto max-w-6xl space-y-6 pr-2">
      {/* Header */}
      <div className="bg-white p-6 rounded-3xl border border-slate-200/90 shadow-2xs flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-emerald-50 text-emerald-600 border border-emerald-200">
              <Database className="w-5 h-5" />
            </div>
            <h2 className="text-xl sm:text-2xl font-extrabold text-slate-900 tracking-tight">
              Threat Intelligence RAG Knowledge Base
            </h2>
          </div>
          <p className="text-xs text-slate-500 mt-1.5 max-w-xl">
            MITRE ATT&amp;CK TTP vector repository queried automatically by the Agentic Threat Intel RAG engine.
          </p>
        </div>

        {/* Search */}
        <form onSubmit={handleSearch} className="flex items-center gap-2">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search MITRE ID, campaign, keyword..."
              className="w-64 bg-slate-50 border border-slate-200 rounded-xl pl-9 pr-3 py-2 text-xs text-slate-800 focus:bg-white focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white font-bold text-xs rounded-xl shadow-xs transition cursor-pointer"
          >
            Search
          </button>
        </form>
      </div>

      {/* Threat Cards */}
      {isLoading ? (
        <div className="p-12 text-center text-gray-400 flex items-center justify-center gap-2">
          <RefreshCw className="w-5 h-5 animate-spin text-emerald-600" />
          <span className="text-xs font-semibold">Querying threat intel repository...</span>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {threats.map((t) => (
            <div
              key={t.id}
              className="bg-white rounded-2xl border border-gray-200 p-5 shadow-2xs hover:shadow-sm transition flex flex-col justify-between space-y-4"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 font-bold">
                      {t.id}
                    </span>
                    <h3 className="text-sm font-bold text-gray-900 mt-1.5">{t.title}</h3>
                  </div>
                  <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full border ${
                    t.severity === 'CRITICAL' ? 'bg-red-50 text-red-700 border-red-200' :
                    t.severity === 'HIGH' ? 'bg-amber-50 text-amber-700 border-amber-200' :
                    'bg-emerald-50 text-emerald-700 border-emerald-200'
                  }`}>
                    {t.severity}
                  </span>
                </div>

                <div className="flex flex-wrap gap-2 my-2.5 font-mono text-[10px]">
                  <span className="px-2 py-0.5 rounded bg-gray-50 text-gray-700 border border-gray-200">
                    MITRE: {t.mitre_id}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200">
                    {t.tactic}
                  </span>
                </div>

                <p className="text-xs text-gray-600 leading-relaxed">
                  {t.description}
                </p>

                {t.keywords && t.keywords.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-1">
                    {t.keywords.map((kw: string, i: number) => (
                      <span key={i} className="text-[10px] font-mono px-2 py-0.5 rounded bg-gray-50 text-gray-500 border border-gray-100">
                        {kw}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-gray-100 text-xs text-gray-500">
                <strong className="text-emerald-700 font-mono">SOC Playbook: </strong>
                {t.recommended_playbook || t.playbook}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
