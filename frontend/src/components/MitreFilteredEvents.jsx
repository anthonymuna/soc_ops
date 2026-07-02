import React from 'react';
import { ShieldAlert, X } from 'lucide-react';

export default function MitreFilteredEvents({ selectedMitreId, onClearFilter, filteredAlerts }) {
  return (
    <div className="glass-panel p-5 rounded-xl flex flex-col h-full border-slate-800 overflow-hidden">
      <div className="flex items-center justify-between mb-4 border-b border-slate-800/40 pb-3 flex-shrink-0">
        <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-[0.2em]">
          {selectedMitreId ? 'MITRE ATT&CK Events' : 'MITRE Event Viewer'}
        </h3>
        {selectedMitreId && (
          <button 
            onClick={onClearFilter}
            className="flex items-center gap-1 text-[10px] bg-slate-800/60 hover:bg-slate-800 border border-slate-700/80 px-2 py-1 rounded text-slate-300 transition-colors"
          >
            <span>Clear Filter ({selectedMitreId})</span>
            <X className="w-3 h-3" />
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto pr-1 min-h-0">
        {!selectedMitreId ? (
          <div className="flex flex-col items-center justify-center h-full text-center p-6 text-slate-500">
            <div className="w-12 h-12 rounded-full bg-slate-900 border border-slate-800/60 flex items-center justify-center mb-3">
              <ShieldAlert className="w-6 h-6 text-slate-600" />
            </div>
            <span className="text-xs font-semibold text-slate-400 mb-1">No MITRE Filter Active</span>
            <p className="text-[10px] text-slate-500 max-w-[200px] leading-normal">
              Click on a tactic header or technique card in the MITRE ATT&CK matrix to view corresponding alerts.
            </p>
          </div>
        ) : filteredAlerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center p-6 text-slate-500">
            <span className="text-xs font-semibold text-slate-400 mb-1">No Matching Events</span>
            <p className="text-[10px] text-slate-500 leading-normal">
              No recent anomalies matched the selected filter {selectedMitreId}.
            </p>
          </div>
        ) : (
          <div className="space-y-2">
            {filteredAlerts.map((a, idx) => {
              const severityColor = 
                a.ml_severity === 'critical' ? 'text-rose-400 bg-rose-500/10 border-rose-500/20' :
                a.ml_severity === 'high' ? 'text-amber-400 bg-amber-500/10 border-amber-500/20' :
                'text-sky-400 bg-sky-500/10 border-sky-500/20';

              return (
                <div 
                  key={a.alert_id || idx} 
                  className="p-2.5 rounded-lg bg-[#0c1322] border border-slate-800/60 flex flex-col gap-1 text-[11px] hover:border-slate-700/80 transition-colors"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-300 font-mono">
                      {a.event_type || 'Anomaly'}
                    </span>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] border font-bold uppercase ${severityColor}`}>
                      {a.ml_severity || 'info'}
                    </span>
                  </div>
                  
                  {a.ml_explanation && (
                    <p className="text-slate-400 text-[10px] leading-relaxed line-clamp-2">
                      {a.ml_explanation}
                    </p>
                  )}

                  <div className="flex items-center justify-between text-[9px] text-slate-500 font-mono mt-1 pt-1.5 border-t border-slate-900/60">
                    <span>Host: {a.agent_name || 'N/A'}</span>
                    <span>{a.ml_detected_at ? new Date(a.ml_detected_at).toLocaleString() : 'N/A'}</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
