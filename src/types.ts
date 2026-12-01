export interface AttackLog {
  id: string;
  timestamp: string;
  protocol: string;
  port: number;
  sourceIp: string;
  country: string;
  city: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  payload: string;
  sha256?: string;
  username?: string;
  password?: string;
  action: string;
}

export interface ProtocolSensor {
  id: string;
  name: string;
  port: number;
  status: 'active' | 'idle' | 'disabled';
  connections: number;
  threatLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  description: string;
}

export interface InvariantCheck {
  id: string;
  name: string;
  status: 'passed' | 'warning' | 'failed';
  description: string;
  details: string;
}

export interface SystemStatus {
  running: boolean;
  uptime: number;
  totalAttacks: number;
  blockedIps: number;
  secretsMode: boolean;
  protocolsCount: number;
  invariantsCount: number;
}

export type TerminalTheme = 'matrix' | 'cyberpunk' | 'monokai' | 'amber' | 'emerald' | 'sunset';
