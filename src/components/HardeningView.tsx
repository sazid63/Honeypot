import React, { useState, useEffect } from 'react';
import { Shield, Terminal, Copy, Check, Lock } from 'lucide-react';

export const HardeningView: React.FC = () => {
  const [hardeningData, setHardeningData] = useState<any>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    fetch('/api/harden')
      .then(res => res.json())
      .then(data => setHardeningData(data))
      .catch(err => console.error(err));
  }, []);

  const copyRules = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-6 pb-12">
      <div>
        <h3 className="text-xl font-bold text-white">Firewall Hardening & Egress Prevention</h3>
        <p className="text-xs text-slate-400 mt-1">
          Applies OS-level firewall rules to block all outbound sockets and restrict inbound traffic strictly to deception ports.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Windows Firewall */}
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h4 className="text-sm font-bold text-white flex items-center gap-2">
                <Shield className="w-4 h-4 text-cyan-400" />
                <span>Windows PowerShell Hardening (`harden.ps1`)</span>
              </h4>
              <span className="text-xs text-emerald-400 font-mono">Status: Applied</span>
            </div>

            <div className="space-y-3 font-mono text-xs">
              {hardeningData?.windowsRules.map((rule: string, i: number) => (
                <div key={i} className="p-3 bg-slate-950 rounded-xl border border-slate-800 text-slate-300">
                  {rule}
                </div>
              ))}
            </div>
          </div>

          <div className="mt-6 pt-4 border-t border-slate-800 flex justify-end">
            <button
              onClick={() => copyRules(hardeningData?.windowsRules.join('\n'))}
              className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg transition-colors"
            >
              {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
              <span>{copied ? 'Copied to Clipboard' : 'Copy PowerShell Rules'}</span>
            </button>
          </div>
        </div>

        {/* Linux IPTables */}
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h4 className="text-sm font-bold text-white flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <span>Linux IPTables / UFW Rules</span>
              </h4>
              <span className="text-xs text-emerald-400 font-mono">Status: Verified</span>
            </div>

            <div className="space-y-3 font-mono text-xs">
              {hardeningData?.linuxRules.map((rule: string, i: number) => (
                <div key={i} className="p-3 bg-slate-950 rounded-xl border border-slate-800 text-slate-300">
                  {rule}
                </div>
              ))}
            </div>
          </div>

          <div className="mt-6 pt-4 border-t border-slate-800 flex justify-end">
            <button
              onClick={() => copyRules(hardeningData?.linuxRules.join('\n'))}
              className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg transition-colors"
            >
              <Copy className="w-4 h-4" />
              <span>Copy Linux Rules</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
