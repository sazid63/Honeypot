import React, { useState } from 'react';
import { Zap, X, ShieldAlert, Terminal, CheckCircle2 } from 'lucide-react';

interface SimulatorModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSimulated: () => void;
}

export const SimulatorModal: React.FC<SimulatorModalProps> = ({ isOpen, onClose, onSimulated }) => {
  const [protocol, setProtocol] = useState('SSH');
  const [severity, setSeverity] = useState('critical');
  const [loading, setLoading] = useState(false);
  const [successMsg, setSuccessMsg] = useState(false);

  if (!isOpen) return null;

  const handleSimulate = async () => {
    setLoading(true);
    try {
      await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ protocol, severity })
      });
      setSuccessMsg(true);
      onSimulated();
      setTimeout(() => {
        setSuccessMsg(false);
        onClose();
      }, 1200);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
      <div className="w-full max-w-md p-6 rounded-2xl bg-slate-900 border border-slate-800 shadow-2xl relative">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-3 mb-4">
          <div className="p-2.5 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
            <Zap className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-lg font-bold text-white">Simulate Inbound Attack</h3>
            <p className="text-xs text-slate-400">Inject test traffic to observe live terminal stream and charts</p>
          </div>
        </div>

        {successMsg ? (
          <div className="py-8 text-center space-y-3">
            <CheckCircle2 className="w-12 h-12 text-emerald-400 mx-auto animate-bounce" />
            <h4 className="text-sm font-bold text-white">Attack Packet Injected Successfully!</h4>
            <p className="text-xs text-slate-400">Check the live terminal and SOC dashboard feed.</p>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Target Protocol Sensor</label>
              <select
                value={protocol}
                onChange={e => setProtocol(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="SSH">SSH (Port 22)</option>
                <option value="Telnet">Telnet (Port 23)</option>
                <option value="Redis">Redis (Port 6379)</option>
                <option value="MySQL">MySQL (Port 3306)</option>
                <option value="HTTP">HTTP (Port 80)</option>
                <option value="FTP">FTP (Port 21)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Threat Severity</label>
              <select
                value={severity}
                onChange={e => setSeverity(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="critical">Critical (RCE / Botnet)</option>
                <option value="high">High (Brute-Force)</option>
                <option value="medium">Medium (Scanner Probe)</option>
                <option value="low">Low (Information Leak)</option>
              </select>
            </div>

            <div className="pt-4 flex items-center justify-end gap-3">
              <button
                onClick={onClose}
                className="px-4 py-2 text-xs font-medium text-slate-400 hover:text-white transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleSimulate}
                disabled={loading}
                className="px-5 py-2.5 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs rounded-xl transition-colors shadow-lg shadow-cyan-500/20"
              >
                {loading ? 'Injecting...' : 'Inject Attack Packet'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
