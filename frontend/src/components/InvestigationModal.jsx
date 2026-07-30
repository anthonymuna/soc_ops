import React, { useMemo } from 'react';
import { X, ShieldAlert, Activity, Cpu, Server, Network, FileCode, AlertTriangle, Crosshair, Clock, Globe } from 'lucide-react';
import { getAgentName, getSrcIp, getDstIp, getEventType, getMessage } from '../utils/fieldExtractor';

const MITRE = {
  T1046: 'Network Scan', T1110: 'Brute Force', 'T1110.001': 'Brute Force',
  T1021: 'Lateral Move', 'T1021.002': 'Lateral Move (SMB)',
  T1041: 'Data Exfil', T1071: 'C2 Beacon', T1018: 'Recon',
  T1049: 'Net Discovery', T1057: 'Proc Discovery', T1082: 'Sys Info',
  T1083: 'File Discovery', T1105: 'Tool Transfer', T1059: 'Execution',
  T1498: 'DoS', 'T1498.001': 'SYN Flood', T1190: 'Initial Access',
  T1048: 'Exfiltration', T1068: 'Privilege Escalation', T1571: 'Non-Std Port',
};

const SEV = {
  critical: { bg: 'bg-[#ff2e63]/20', border: 'border-[#ff2e63]/50', text: 'text-[#ff2e63]' },
  high:     { bg: 'bg-[#f9d342]/20', border: 'border-[#f9d342]/50', text: 'text-[#f9d342]' },
  medium:   { bg: 'bg-violet-500/20', border: 'border-violet-500/50', text: 'text-violet-400' },
  low:      { bg: 'bg-cyan-500/20', border: 'border-cyan-500/50', text: 'text-cyan-400' },
  info:     { bg: 'bg-slate-700/20', border: 'border-slate-700/50', text: 'text-slate-400' },
};

export default function InvestigationModal({ alert, onClose }) {
  if (!alert) return null;

  const agentName = getAgentName(alert);
  const srcIp = getSrcIp(alert) || 'N/A';
  const dstIp = getDstIp(alert) || 'N/A';
  const eventType = getEventType(alert);
  const message = getMessage(alert);
  const mlExplanation = alert.ml_explanation || "No advanced ML explanation available. The system flagged this event due to statistical anomalies compared to standard baselines.";
  
  const rawTs = alert.ml_detected_at || alert['@timestamp'] || new Date().toISOString();
  const timestamp = new Date(rawTs).toLocaleString();

  let ids = [];
  if (Array.isArray(alert.mitre_id)) ids.push(...alert.mitre_id);
  else if (typeof alert.mitre_id === 'string') ids.push(alert.mitre_id);
  if (ids.length === 0 && alert.mitre_technique) {
    if (Array.isArray(alert.mitre_technique)) ids.push(...alert.mitre_technique.filter(x => typeof x === 'string' && x.startsWith('T')));
    else if (typeof alert.mitre_technique === 'string' && alert.mitre_technique.startsWith('T')) ids.push(alert.mitre_technique);
  }
  const mitreId = ids[0] || 'Unknown TTP';
  const mitreName = MITRE[mitreId] || eventType || 'General Anomaly';
  const sevStyle = SEV[alert.ml_severity] || SEV.info;
  
  // Try to parse out affected files or processes from raw data
  const affectedFile = alert.raw?.data?.file || alert.raw?.syscheck?.path || 'N/A';
  const processName = alert.raw?.data?.process?.name || alert.raw?.process?.name || 'N/A';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6 bg-[#030712]/80 backdrop-blur-md transition-opacity">
      <div className="relative w-full max-w-4xl max-h-[calc(100dvh-1rem)] sm:max-h-[calc(100dvh-3rem)] bg-[#0c1322] border border-slate-700 rounded-xl shadow-2xl flex flex-col overflow-hidden animate-in fade-in zoom-in-95 duration-200">
        
        {/* Header */}
        <div className={`flex items-start justify-between gap-3 px-4 sm:px-6 py-4 border-b border-slate-700/50 ${sevStyle.bg}`}>
          <div className="flex items-center gap-3">
            <ShieldAlert className={`w-6 h-6 ${sevStyle.text}`} />
            <div>
              <h2 className="text-lg font-bold text-slate-100 uppercase tracking-widest flex items-center gap-2">
                Incident Investigation
                <span className={`text-[10px] px-2 py-0.5 rounded border font-mono tracking-wider ${sevStyle.border} ${sevStyle.text}`}>
                  {alert.ml_severity?.toUpperCase() || 'INFO'}
                </span>
              </h2>
              <div className="text-xs text-slate-400 font-mono flex items-center gap-2 mt-1">
                <Clock className="w-3 h-3" /> {timestamp}
              </div>
            </div>
          </div>
          <button 
            onClick={onClose}
            className="p-2 rounded hover:bg-slate-800/50 text-slate-400 hover:text-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="overflow-y-auto p-3 sm:p-6 space-y-4 sm:space-y-6">
          
          {/* Executive Summary / Explanation */}
          <section className="bg-slate-800/20 border border-slate-700/50 rounded-lg p-5">
            <h3 className="flex items-center gap-2 text-sm font-bold text-cyan-400 uppercase tracking-widest mb-3">
              <Activity className="w-4 h-4" /> Threat Analysis
            </h3>
            <p className="text-slate-300 text-sm leading-relaxed mb-4">
              {mlExplanation}
            </p>
            <div className="text-xs text-slate-400 border-t border-slate-700/50 pt-3">
              <span className="font-bold text-slate-300">Raw Description:</span> {message}
            </div>
          </section>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            
            {/* Host & Network */}
            <section className="space-y-4">
              <h3 className="flex items-center gap-2 text-sm font-bold text-violet-400 uppercase tracking-widest border-b border-slate-700/50 pb-2">
                <Server className="w-4 h-4" /> Origin & Target
              </h3>
              
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="bg-[#111827] p-3 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase font-bold mb-1">Agent / Host</div>
                  <div className="text-sm text-slate-200 font-mono break-all">{agentName}</div>
                </div>
                <div className="bg-[#111827] p-3 rounded border border-slate-800">
                  <div className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</div>
                  <div className="text-sm text-slate-200 font-mono capitalize">{alert.connector || 'Wazuh'}</div>
                </div>
              </div>

              <div className="bg-[#111827] p-4 rounded border border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 text-slate-400 text-xs">
                    <Globe className="w-4 h-4 text-cyan-500" /> Source IP
                  </div>
                  <span className="font-mono text-sm text-cyan-400">{srcIp}</span>
                </div>
                <div className="flex items-center justify-between border-t border-slate-800 pt-3">
                  <div className="flex items-center gap-2 text-slate-400 text-xs">
                    <Network className="w-4 h-4 text-rose-500" /> Destination IP
                  </div>
                  <span className="font-mono text-sm text-rose-400">{dstIp}</span>
                </div>
              </div>
            </section>

            {/* Attack Vectors & Indicators */}
            <section className="space-y-4">
              <h3 className="flex items-center gap-2 text-sm font-bold text-[#f9d342] uppercase tracking-widest border-b border-slate-700/50 pb-2">
                <Crosshair className="w-4 h-4" /> Indicators of Compromise
              </h3>
              
              <div className="bg-[#111827] p-4 rounded border border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="text-[10px] text-slate-500 uppercase font-bold">MITRE ATT&CK</div>
                  <div className="text-sm font-mono text-[#f9d342]">
                    {mitreId} - {mitreName}
                  </div>
                </div>
                <div className="flex items-center justify-between border-t border-slate-800 pt-3">
                  <div className="text-[10px] text-slate-500 uppercase font-bold">Event Type</div>
                  <div className="text-sm font-mono text-slate-200">{eventType}</div>
                </div>
                <div className="flex items-center justify-between border-t border-slate-800 pt-3">
                  <div className="text-[10px] text-slate-500 uppercase font-bold">ML Classifier</div>
                  <div className="text-sm font-mono text-emerald-400 uppercase">
                    {alert.ml_rf_class || 'Unknown'} ({(alert.ml_rf_confidence * 100 || 0).toFixed(0)}%)
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="bg-[#111827] p-3 rounded border border-slate-800">
                  <div className="flex items-center gap-2 text-[10px] text-slate-500 uppercase font-bold mb-1">
                    <FileCode className="w-3 h-3" /> Affected File
                  </div>
                  <div className="text-xs text-slate-300 font-mono break-all line-clamp-2" title={affectedFile}>
                    {affectedFile}
                  </div>
                </div>
                <div className="bg-[#111827] p-3 rounded border border-slate-800">
                  <div className="flex items-center gap-2 text-[10px] text-slate-500 uppercase font-bold mb-1">
                    <Cpu className="w-3 h-3" /> Process
                  </div>
                  <div className="text-xs text-slate-300 font-mono break-all line-clamp-2" title={processName}>
                    {processName}
                  </div>
                </div>
              </div>
            </section>
            
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-4 border-t border-slate-700/50 bg-slate-900/50 flex items-center justify-end gap-3">
          <button
            onClick={onClose}
            className="px-5 py-2 text-sm font-semibold text-slate-300 hover:text-slate-100 transition-colors"
          >
            Close
          </button>
          <button
            onClick={() => {
              const event = new CustomEvent('ai-investigate', {
                detail: { message: `Analyze this threat further: MITRE ${mitreId} on ${agentName}` }
              });
              window.dispatchEvent(event);
              onClose();
            }}
            className="flex items-center gap-2 px-5 py-2 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 hover:border-cyan-400/50 rounded-md text-sm font-semibold transition-all"
          >
            <Activity className="w-4 h-4" /> Ask SOC Copilot
          </button>
        </div>
      </div>
    </div>
  );
}
