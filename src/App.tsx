import React, { useState, useEffect } from 'react';
import { Header } from './components/Header';
import { DashboardView } from './components/DashboardView';
import { TerminalConsole } from './components/TerminalConsole';
import { ProtocolsView } from './components/ProtocolsView';
import { AuditsView } from './components/AuditsView';
import { HardeningView } from './components/HardeningView';
import { SimulatorModal } from './components/SimulatorModal';
import { AttackLog, ProtocolSensor, SystemStatus, InvariantCheck } from './types';

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [protocols, setProtocols] = useState<ProtocolSensor[]>([]);
  const [logs, setLogs] = useState<AttackLog[]>([]);
  const [invariants, setInvariants] = useState<InvariantCheck[]>([]);
  const [isSimulatorOpen, setIsSimulatorOpen] = useState(false);

  const fetchData = async () => {
    try {
      const [statusRes, protoRes, logsRes, auditRes] = await Promise.all([
        fetch('/api/status'),
        fetch('/api/protocols'),
        fetch('/api/logs'),
        fetch('/api/audit')
      ]);

      const statusData = await statusRes.json();
      const protoData = await protoRes.json();
      const logsData = await logsRes.json();
      const auditData = await auditRes.json();

      setStatus(statusData);
      setProtocols(protoData);
      setLogs(logsData);
      setInvariants(auditData.invariants || []);
    } catch (err) {
      console.error('Failed to fetch honeypot backend state:', err);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 4000);
    return () => clearInterval(interval);
  }, []);

  const handleToggleRun = async () => {
    if (!status) return;
    try {
      const res = await fetch('/api/control', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: status.running ? 'stop' : 'start' })
      });
      const data = await res.json();
      setStatus(prev => prev ? { ...prev, running: data.running } : null);
    } catch (err) {
      console.error(err);
    }
  };

  const handleToggleProtocol = async (id: string) => {
    try {
      await fetch(`/api/protocols/${id}/toggle`, { method: 'POST' });
      fetchData();
    } catch (err) {
      console.error(err);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      <Header
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        status={status}
        onToggleRun={handleToggleRun}
        onSimulate={() => setIsSimulatorOpen(true)}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-8">
        {activeTab === 'dashboard' && (
          <DashboardView
            status={status}
            protocols={protocols}
            logs={logs}
            onRefresh={fetchData}
            onSimulate={() => setIsSimulatorOpen(true)}
          />
        )}

        {activeTab === 'terminal' && (
          <div className="space-y-6">
            <div>
              <h3 className="text-xl font-bold text-white">Live Terminal Dashboard</h3>
              <p className="text-xs text-slate-400 mt-1">
                Colorful ANSI-compatible interactive terminal console with adjustable themes and real-time packet inspection.
              </p>
            </div>
            <TerminalConsole />
          </div>
        )}

        {activeTab === 'protocols' && (
          <ProtocolsView
            protocols={protocols}
            onToggleProtocol={handleToggleProtocol}
          />
        )}

        {activeTab === 'audit' && (
          <AuditsView invariants={invariants} />
        )}

        {activeTab === 'hardening' && (
          <HardeningView />
        )}
      </main>

      <SimulatorModal
        isOpen={isSimulatorOpen}
        onClose={() => setIsSimulatorOpen(false)}
        onSimulated={fetchData}
      />
    </div>
  );
}
