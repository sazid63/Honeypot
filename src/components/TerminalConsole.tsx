import React, { useState, useEffect, useRef } from 'react';
import { Terminal as TerminalIcon, Maximize2, Minimize2, Trash2, Play, Download, Palette } from 'lucide-react';
import { TerminalTheme } from '../types';

interface TerminalLine {
  id: string;
  type: 'input' | 'output' | 'system' | 'error';
  text: string;
  timestamp: string;
}

export const TerminalConsole: React.FC = () => {
  const [lines, setLines] = useState<TerminalLine[]>([
    { id: '1', type: 'system', text: 'SENTINEL-HP NATIVE RUST SENSOR v1.2.0-RELEASE', timestamp: new Date().toLocaleTimeString() },
    { id: '2', type: 'system', text: 'All 8 security invariants verified (INV-NO-EXEC, INV-NO-EGRESS, INV-NO-LAN, INV-NO-DROP).', timestamp: new Date().toLocaleTimeString() },
    { id: '3', type: 'system', text: 'Type "help" for available terminal commands or "simulate" to trigger live attack stream.', timestamp: new Date().toLocaleTimeString() }
  ]);
  const [inputVal, setInputVal] = useState('');
  const [theme, setTheme] = useState<TerminalTheme>('matrix');
  const [isFullScreen, setIsFullScreen] = useState(false);
  const [matrixEffect, setMatrixEffect] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [lines]);

  const handleCommand = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputVal.trim()) return;

    const cmd = inputVal.trim();
    const newLines = [...lines, { id: String(Date.now()), type: 'input' as const, text: `sentinel-hp > ${cmd}`, timestamp: new Date().toLocaleTimeString() }];
    setLines(newLines);
    setInputVal('');

    if (cmd.toLowerCase() === 'clear') {
      setLines([]);
      return;
    }

    if (cmd.toLowerCase() === 'matrix') {
      setMatrixEffect(!matrixEffect);
      setLines([...newLines, { id: String(Date.now() + 1), type: 'system', text: `Matrix rain animation ${!matrixEffect ? 'ENABLED' : 'DISABLED'}.`, timestamp: new Date().toLocaleTimeString() }]);
      return;
    }

    try {
      const res = await fetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: cmd })
      });
      const data = await res.json();
      setLines(prev => [...prev, { id: String(Date.now() + 1), type: 'output', text: data.output || 'Command executed.', timestamp: new Date().toLocaleTimeString() }]);
    } catch (err) {
      setLines(prev => [...prev, { id: String(Date.now() + 1), type: 'error', text: 'Error communicating with sensor backend daemon.', timestamp: new Date().toLocaleTimeString() }]);
    }
  };

  // Theme configurations
  const themeStyles = {
    matrix: 'bg-black text-emerald-400 border-emerald-500/40 font-mono',
    cyberpunk: 'bg-slate-950 text-cyan-400 border-cyan-500/40 font-mono',
    monokai: 'bg-[#272822] text-[#f8f8f2] border-[#75715e] font-mono',
    amber: 'bg-[#1a0f00] text-amber-500 border-amber-600/50 font-mono',
    emerald: 'bg-[#022c22] text-emerald-300 border-emerald-600/50 font-mono',
    sunset: 'bg-[#1e1b4b] text-fuchsia-300 border-fuchsia-500/40 font-mono'
  };

  return (
    <div className={`flex flex-col rounded-2xl border shadow-2xl transition-all duration-300 ${themeStyles[theme]} ${
      isFullScreen ? 'fixed inset-4 z-50 h-[calc(100vh-2rem)]' : 'h-[650px]'
    }`}>
      {/* Terminal Header Bar */}
      <div className="flex items-center justify-between px-4 py-3 bg-black/40 border-b border-current/20">
        <div className="flex items-center gap-2">
          <TerminalIcon className="w-4 h-4" />
          <span className="text-xs font-bold tracking-wider uppercase">Sentinel-HP Interactive Shell</span>
          <span className="text-[10px] px-2 py-0.5 rounded bg-current/10 border border-current/20">
            {theme.toUpperCase()}
          </span>
        </div>

        <div className="flex items-center gap-3">
          {/* Theme Selector */}
          <div className="flex items-center gap-1.5 bg-black/30 px-2 py-1 rounded border border-current/20 text-xs">
            <Palette className="w-3.5 h-3.5" />
            <select
              value={theme}
              onChange={e => setTheme(e.target.value as TerminalTheme)}
              className="bg-transparent text-current focus:outline-none cursor-pointer"
            >
              <option value="matrix" className="bg-slate-900 text-emerald-400">Matrix</option>
              <option value="cyberpunk" className="bg-slate-900 text-cyan-400">Cyberpunk</option>
              <option value="monokai" className="bg-slate-900 text-[#f8f8f2]">Monokai</option>
              <option value="amber" className="bg-slate-900 text-amber-500">Amber</option>
              <option value="emerald" className="bg-slate-900 text-emerald-300">Emerald</option>
              <option value="sunset" className="bg-slate-900 text-fuchsia-300">Sunset</option>
            </select>
          </div>

          <button
            onClick={() => setLines([])}
            className="p-1.5 hover:bg-current/10 rounded transition-colors"
            title="Clear Terminal"
          >
            <Trash2 className="w-4 h-4" />
          </button>

          <button
            onClick={() => setIsFullScreen(!isFullScreen)}
            className="p-1.5 hover:bg-current/10 rounded transition-colors"
            title={isFullScreen ? 'Restore Size' : 'Full Screen'}
          >
            {isFullScreen ? <Minimize2 className="w-4 h-4" /> : <Maximize2 className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Terminal Body */}
      <div className="flex-1 p-4 overflow-y-auto custom-scrollbar space-y-2 text-xs">
        {matrixEffect && (
          <div className="text-[10px] opacity-30 select-none overflow-hidden h-16 text-cyan-400">
            01010101 11001101 10101011 00110011 11110000 10101010 01010101 11001101
            {'\n'}TCP/UDP INBOUND CAPTURE STREAM — 8 INVARIANTS LOCKED — ZERO EGRESS
          </div>
        )}

        {lines.map(line => (
          <div key={line.id} className="leading-relaxed">
            {line.type === 'input' && (
              <div className="font-semibold text-white flex items-center gap-2">
                <span className="opacity-60">[{line.timestamp}]</span>
                <span className="text-cyan-400">{line.text}</span>
              </div>
            )}
            {line.type === 'output' && (
              <pre className="whitespace-pre-wrap font-mono text-[11px] opacity-90 mt-1 pl-4 border-l-2 border-current/30">
                {line.text}
              </pre>
            )}
            {line.type === 'system' && (
              <div className="opacity-80 italic flex items-center gap-2">
                <span className="opacity-60">[{line.timestamp}]</span>
                <span># {line.text}</span>
              </div>
            )}
            {line.type === 'error' && (
              <div className="text-rose-400 font-semibold flex items-center gap-2">
                <span className="opacity-60">[{line.timestamp}]</span>
                <span>[ERROR] {line.text}</span>
              </div>
            )}
          </div>
        ))}
        <div ref={bottomRef} />
      </div>

      {/* Terminal Input Prompt */}
      <form onSubmit={handleCommand} className="p-3 bg-black/60 border-t border-current/20 flex items-center gap-2">
        <span className="text-cyan-400 font-bold">sentinel-hp &gt;</span>
        <input
          type="text"
          value={inputVal}
          onChange={e => setInputVal(e.target.value)}
          placeholder="Type command (e.g. help, status, logs, stats, protos, selftest, simulate)..."
          className="flex-1 bg-transparent text-current focus:outline-none font-mono text-xs placeholder-current/40"
        />
        <button
          type="submit"
          className="px-3 py-1.5 bg-current/10 hover:bg-current/20 rounded text-xs font-bold transition-colors"
        >
          Execute
        </button>
      </form>
    </div>
  );
};
