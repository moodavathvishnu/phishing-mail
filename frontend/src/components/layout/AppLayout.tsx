import React, { useState } from 'react';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import { ThreatLabModal } from '../lab/ThreatLabModal';

interface Props {
  children: React.ReactNode;
  activeView: string;
  onNavigate: (view: string) => void;
  activeCategory: string;
  onCategoryChange: (category: string) => void;
  searchQuery: string;
  onSearchChange: (query: string) => void;
  onSync: () => void;
  isSyncing: boolean;
  onSelectEmailId: (id: string) => void;
}

export const AppLayout: React.FC<Props> = ({
  children,
  activeView,
  onNavigate,
  activeCategory,
  onCategoryChange,
  searchQuery,
  onSearchChange,
  onSync,
  isSyncing,
  onSelectEmailId,
}) => {
  const [isSimulatorOpen, setIsSimulatorOpen] = useState(false);
  const [isSidebarOpen, setIsSidebarOpen] = useState(true);

  const handleIngestSuccess = (newEmailId: string) => {
    onSync();
    onNavigate('inbox');
    onSelectEmailId(newEmailId);
  };

  return (
    <div className="flex flex-col h-screen w-screen bg-[#FBFBFD] overflow-hidden font-['Plus_Jakarta_Sans',sans-serif] text-slate-900">
      {/* Top Header */}
      <Header
        searchQuery={searchQuery}
        onSearchChange={onSearchChange}
        activeView={activeView}
        onNavigate={onNavigate}
        onOpenSimulator={() => setIsSimulatorOpen(true)}
        isSidebarOpen={isSidebarOpen}
        onToggleSidebar={() => setIsSidebarOpen((prev) => !prev)}
      />

      {/* Main Split Layout */}
      <div className="flex flex-1 overflow-hidden">
        <div
          className={`h-full shrink-0 transition-all duration-300 ease-in-out overflow-hidden ${
            isSidebarOpen ? 'w-60 opacity-100' : 'w-0 opacity-0 pointer-events-none'
          }`}
        >
          <Sidebar
            activeView={activeView}
            onNavigate={onNavigate}
            activeCategory={activeCategory}
            onCategoryChange={onCategoryChange}
            onOpenSimulator={() => setIsSimulatorOpen(true)}
            onSync={onSync}
            isSyncing={isSyncing}
            onClose={() => setIsSidebarOpen(false)}
          />
        </div>

        <main className="flex-1 p-4 overflow-hidden transition-all duration-300">{children}</main>
      </div>

      {/* Simulator Modal */}
      <ThreatLabModal
        isOpen={isSimulatorOpen}
        onClose={() => setIsSimulatorOpen(false)}
        onIngestSuccess={handleIngestSuccess}
      />
    </div>
  );
};
