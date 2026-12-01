import React from 'react';
import { Server, Shield, Power, Activity, Lock, AlertTriangle } from 'lucide-react';
import { ProtocolSensor } from '../types';

interface ProtocolsViewProps {
  protocols: ProtocolSensor[];
  onToggleProtocol: (id: string) => void;
}

export const ProtocolsView: React.FC<ProtocolsViewProps> = ({ protocols, onToggleProtocol }) => {
  return (
    <div className="space-y-6 pb-12">
      <div>
        <h3 className="text-xl font-bold text-white">Multi-Protocol Deception Sensors</h3>
        <p className="text-xs text-slate-400 mt-1">
          Configured to listen on 18 common service ports, talking just enough protocol to look authentic while logging every attack attempt.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {protocols.map(proto => (
          <div key={proto.id} className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                    <Server className="w-4 h-4" />
                  </div>
                  <div>
                    <h4 className="text-sm font-bold text-white">{proto.name}</h4>
                    <span className="text-xs font-mono text-cyan-400">Port :{proto.port}</span>
                  </div>
                </div>

                <button
                  onClick={() => onToggleProtocol(proto.id)}
                  className={`px-3 py-1 rounded-full text-xs font-medium transition-colors ${
                    proto.status === 'active'
                      ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}
                >
                  {proto.status === 'active' ? 'Active' : 'Disabled'}
                </button>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed mt-2">
                {proto.description}
              </p>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-800 flex items-center justify-between text-xs">
              <div className="flex items-center gap-1.5 text-slate-400">
                <Activity className="w-3.5 h-3.5 text-cyan-400" />
                <span>Captured: <strong className="text-white font-mono">{proto.connections}</strong></span>
              </div>
              
              <span className={`px-2 py-0.5 rounded font-mono text-[10px] ${
                proto.threatLevel === 'Critical' ? 'bg-rose-500/10 text-rose-400 border border-rose-500/30' :
                proto.threatLevel === 'High' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/30' :
                'bg-amber-500/10 text-amber-400 border border-amber-500/30'
              }`}>
                {proto.threatLevel} Threat
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
