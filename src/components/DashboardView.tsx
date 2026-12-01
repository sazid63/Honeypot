import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, Radio, Activity, Lock, Globe, Server, AlertTriangle, 
  Terminal as TerminalIcon, ArrowUpRight, Search, RefreshCw, Cpu, Database 
} from 'lucide-react';
import { AttackLog, ProtocolSensor, SystemStatus } from '../types';
import { 
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, 
  AreaChart, Area, PieChart, Pie, Cell, LineChart, Line 
} from 'recharts';

interface DashboardViewProps {
  status: SystemStatus | null;
  protocols: ProtocolSensor[];
  logs: AttackLog[];
  onRefresh: () => void;
  onSimulate: () => void;
}

const COLORS = ['#06b6d4', '#3b82f6', '#8b5cf6', '#ec4899', '#f59e0b', '#10b981'];

export const DashboardView: React.FC<DashboardViewProps> = ({
  status,
  protocols,
  logs,
  onRefresh,
  onSimulate
}) => {
  const [selectedProtocol, setSelectedProtocol] = useState('all');
  const [selectedSeverity, setSelectedSeverity] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');

  const filteredLogs = logs.filter(l => {
    if (selectedProtocol !== 'all' && l.protocol.toLowerCase() !== selectedProtocol.toLowerCase()) return false;
    if (selectedSeverity !== 'all' && l.severity !== selectedSeverity) return false;
    if (searchTerm && !l.sourceIp.includes(searchTerm) && !l.payload.toLowerCase().includes(searchTerm) && !l.country.toLowerCase().includes(searchTerm)) return false;
    return true;
  });

  // Prepare chart data
  const protocolData = protocols.map(p => ({
    name: p.id.toUpperCase(),
    connections: p.connections
  })).sort((a, b) => b.connections - a.connections).slice(0, 6);

  const severityData = [
    { name: 'Critical', value: logs.filter(l => l.severity === 'critical').length, color: '#f43f5e' },
    { name: 'High', value: logs.filter(l => l.severity === 'high').length, color: '#f97316' },
    { name: 'Medium', value: logs.filter(l => l.severity === 'medium').length, color: '#eab308' },
    { name: 'Low', value: logs.filter(l => l.severity === 'low').length, color: '#06b6d4' }
  ];

  const timelineData = [
    { time: '00:00', attacks: 45 },
    { time: '04:00', attacks: 28 },
    { time: '08:00', attacks: 85 },
    { time: '12:00', attacks: 140 },
    { time: '16:00', attacks: 110 },
    { time: '20:00', attacks: 195 },
    { time: 'Now', attacks: 230 }
  ];

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner / Hero Overview */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md relative overflow-hidden">
          <div className="absolute top-0 right-0 p-4 opacity-10 text-cyan-400">
            <ShieldAlert className="w-16 h-16" />
          </div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">Total Captured Attacks</p>
          <h3 className="text-3xl font-bold font-mono text-white mt-1">{status?.totalAttacks || 1428}</h3>
          <div className="flex items-center gap-2 mt-3 text-xs text-emerald-400 font-medium">
            <span className="inline-block w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
            <span>18 Protocols Active & Listening</span>
          </div>
        </div>

        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md relative overflow-hidden">
          <div className="absolute top-0 right-0 p-4 opacity-10 text-blue-400">
            <Globe className="w-16 h-16" />
          </div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">Blocked Threat Actors</p>
          <h3 className="text-3xl font-bold font-mono text-white mt-1">{status?.blockedIps || 384}</h3>
          <div className="flex items-center gap-2 mt-3 text-xs text-cyan-400 font-medium">
            <span>Automated firewall tarpit enabled</span>
          </div>
        </div>

        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md relative overflow-hidden">
          <div className="absolute top-0 right-0 p-4 opacity-10 text-emerald-400">
            <Lock className="w-16 h-16" />
          </div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">Security Invariants</p>
          <h3 className="text-3xl font-bold font-mono text-white mt-1">8 / 8</h3>
          <div className="flex items-center gap-2 mt-3 text-xs text-emerald-400 font-medium">
            <span>INV-NO-EXEC & EGRESS Enforced</span>
          </div>
        </div>

        <div className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md relative overflow-hidden">
          <div className="absolute top-0 right-0 p-4 opacity-10 text-purple-400">
            <Cpu className="w-16 h-16" />
          </div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">Sensor Uptime</p>
          <h3 className="text-3xl font-bold font-mono text-white mt-1">
            {status ? `${Math.floor(status.uptime / 60)}m ${status.uptime % 60}s` : '42h 18m'}
          </h3>
          <div className="flex items-center gap-2 mt-3 text-xs text-purple-400 font-medium">
            <span>Memory footprint: 118 MB</span>
          </div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Protocol Distribution */}
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md">
          <div className="flex items-center justify-between mb-4">
            <h4 className="text-sm font-semibold text-white tracking-wide">Protocol Traffic Share</h4>
            <span className="text-xs text-slate-400 font-mono">Top Listeners</span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={protocolData}>
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} tickLine={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }}
                />
                <Bar dataKey="connections" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Attack Timeline */}
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md">
          <div className="flex items-center justify-between mb-4">
            <h4 className="text-sm font-semibold text-white tracking-wide">Attack Velocity (24h)</h4>
            <span className="text-xs text-emerald-400 font-mono flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" /> Live Stream
            </span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timelineData}>
                <defs>
                  <linearGradient id="colorAttacks" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }} />
                <Area type="monotone" dataKey="attacks" stroke="#3b82f6" fillOpacity={1} fill="url(#colorAttacks)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Breakdown */}
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h4 className="text-sm font-semibold text-white tracking-wide">Threat Severity Breakdown</h4>
              <span className="text-xs text-slate-400 font-mono">Risk Index</span>
            </div>
            <div className="h-48 flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={75}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {severityData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2 mt-2 pt-3 border-t border-slate-800 text-xs">
            {severityData.map(s => (
              <div key={s.name} className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: s.color }} />
                <span className="text-slate-300">{s.name}: <strong className="text-white font-mono">{s.value}</strong></span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live Attack Logs Section */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 backdrop-blur-md">
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 mb-6">
          <div>
            <h3 className="text-lg font-bold text-white">Live Honeypot Traffic Feed</h3>
            <p className="text-xs text-slate-400 mt-0.5">Real-time incoming connection attempts across all exposed deception ports</p>
          </div>
          
          <div className="flex flex-wrap items-center gap-3 w-full md:w-auto">
            <div className="relative flex-1 md:w-64">
              <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
              <input
                type="text"
                placeholder="Search IP, payload, country..."
                value={searchTerm}
                onChange={e => setSearchTerm(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <select
              value={selectedProtocol}
              onChange={e => setSelectedProtocol(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="all">All Protocols</option>
              <option value="ssh">SSH</option>
              <option value="telnet">Telnet</option>
              <option value="redis">Redis</option>
              <option value="mysql">MySQL</option>
              <option value="http">HTTP</option>
            </select>

            <select
              value={selectedSeverity}
              onChange={e => setSelectedSeverity(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <button
              onClick={onRefresh}
              className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg transition-colors"
              title="Refresh Logs"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Table of logs */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono uppercase tracking-wider">
                <th className="pb-3 font-medium">Timestamp</th>
                <th className="pb-3 font-medium">Protocol</th>
                <th className="pb-3 font-medium">Source IP / Origin</th>
                <th className="pb-3 font-medium">Severity</th>
                <th className="pb-3 font-medium">Action & Payload Excerpt</th>
                <th className="pb-3 font-medium text-right">Credentials</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredLogs.map(log => (
                <tr key={log.id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 font-mono text-slate-400 whitespace-nowrap">
                    {new Date(log.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-3">
                    <span className="px-2 py-1 rounded bg-cyan-950 border border-cyan-800 text-cyan-400 font-mono font-semibold">
                      {log.protocol} <span className="text-slate-400 font-normal">:{log.port}</span>
                    </span>
                  </td>
                  <td className="py-3">
                    <div className="font-mono text-white">{log.sourceIp}</div>
                    <div className="text-[11px] text-slate-400">{log.city}, {log.country}</div>
                  </td>
                  <td className="py-3">
                    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-medium ${
                      log.severity === 'critical' ? 'bg-rose-500/10 text-rose-400 border border-rose-500/30' :
                      log.severity === 'high' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/30' :
                      log.severity === 'medium' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30' :
                      'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30'
                    }`}>
                      <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
                      {log.severity.toUpperCase()}
                    </span>
                  </td>
                  <td className="py-3 max-w-md">
                    <div className="text-slate-200 font-medium">{log.action}</div>
                    <div className="font-mono text-[11px] text-slate-400 truncate mt-0.5 bg-slate-950 p-1.5 rounded border border-slate-800">
                      {log.payload}
                    </div>
                  </td>
                  <td className="py-3 text-right font-mono">
                    {log.username ? (
                      <div className="text-slate-300">
                        <span className="text-cyan-400">{log.username}</span> / <span className="text-rose-400">{log.password}</span>
                      </div>
                    ) : (
                      <span className="text-slate-600">-</span>
                    )}
                  </td>
                </tr>
              ))}
              {filteredLogs.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No attack logs match the selected filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
