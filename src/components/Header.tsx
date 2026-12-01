import React from 'react';
import { Shield, Radio, Terminal, Lock, Cpu, Zap, Activity } from 'lucide-react';
import { SystemStatus } from '../types';

interface HeaderProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  status: SystemStatus | null;
  onToggleRun: () => void;
  onSimulate: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  setActiveTab,
  status,
  onToggleRun,
  onSimulate
}) => {
  return (
    <header className="sticky top-0 z-50 flex items-center justify-between gap-8 px-6 py-4 bg-slate-900/90 backdrop-blur-md border-b border-slate-800 text-slate-100">
      {/* Zone 1: Single text element wordmark */}
      <div className="flex items-center gap-3 shrink-0">
        <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
          <Shield className="w-5 h-5" />
        </div>
        <div className="flex flex-col">
          <span className="text-lg font-bold tracking-tight text-white whitespace-nowrap">
            Sentinel-HP <span className="text-cyan-400 font-mono text-xs px-2 py-0.5 rounded bg-cyan-950/80 border border-cyan-800/60 ml-2">v1.2 SOC</span>
          </span>
        </div>
      </div>

      {/* Zone 2: 4-5 clean single-line text navigation links */}
      <nav className="hidden xl:flex items-center gap-6 text-sm font-medium text-slate-300">
        <button
          onClick={() => setActiveTab('dashboard')}
          className={`hover:text-cyan-400 transition-colors whitespace-nowrap pb-1 border-b-2 ${
            activeTab === 'dashboard' ? 'border-cyan-400 text-cyan-400 font-semibold' : 'border-transparent'
          }`}
        >
          SOC Dashboard
        </button>
        <button
          onClick={() => setActiveTab('terminal')}
          className={`hover:text-cyan-400 transition-colors whitespace-nowrap pb-1 border-b-2 ${
            activeTab === 'terminal' ? 'border-cyan-400 text-cyan-400 font-semibold' : 'border-transparent'
          }`}
        >
          Live Terminal
        </button>
        <button
          onClick={() => setActiveTab('protocols')}
          className={`hover:text-cyan-400 transition-colors whitespace-nowrap pb-1 border-b-2 ${
            activeTab === 'protocols' ? 'border-cyan-400 text-cyan-400 font-semibold' : 'border-transparent'
          }`}
        >
          Protocol Sensors
        </button>
        <button
          onClick={() => setActiveTab('audit')}
          className={`hover:text-cyan-400 transition-colors whitespace-nowrap pb-1 border-b-2 ${
            activeTab === 'audit' ? 'border-cyan-400 text-cyan-400 font-semibold' : 'border-transparent'
          }`}
        >
          Security Audit & Invariants
        </button>
        <button
          onClick={() => setActiveTab('hardening')}
          className={`hover:text-cyan-400 transition-colors whitespace-nowrap pb-1 border-b-2 ${
            activeTab === 'hardening' ? 'border-cyan-400 text-cyan-400 font-semibold' : 'border-transparent'
          }`}
        >
          Firewall Hardening
        </button>
      </nav>

      {/* Zone 3: Primary action & status indicators */}
      <div className="flex items-center gap-3 shrink-0">
        {status && (
          <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700/60 text-xs font-mono text-slate-300">
            <span className={`w-2.5 h-2.5 rounded-full ${status.running ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'}`} />
            <span>{status.running ? 'SENSOR ACTIVE' : 'PAUSED'}</span>
            <span className="text-slate-500">|</span>
            <span className="text-cyan-400">{status.totalAttacks} Attacks</span>
          </div>
        )}

        <button
          onClick={onSimulate}
          className="flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-900 bg-cyan-400 rounded-lg hover:bg-cyan-300 transition-colors whitespace-nowrap shadow-lg shadow-cyan-500/20"
        >
          <Zap className="w-3.5 h-3.5" />
          <span>Simulate Attack</span>
        </button>

        <button
          onClick={onToggleRun}
          className={`px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
            status?.running 
              ? 'bg-rose-500/10 border-rose-500/30 text-rose-400 hover:bg-rose-500/20' 
              : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/20'
          }`}
        >
          {status?.running ? 'Stop Sensor' : 'Start Sensor'}
        </button>
      </div>
    </header>
  );
};
