import React, { useState, useEffect } from 'react';
import { useRawLogs } from '../hooks/useSOC';
import { Database, Search, Filter } from 'lucide-react';
import { getAgentName, getSrcIp, getDstIp, getEventType, getMessage } from '../utils/fieldExtractor';

export default function RawLogsViewer({ onUnauth, selectedConnector, timeframe, initialSearch = '' }) {
  const { logs, error, loading } = useRawLogs(15000, onUnauth, selectedConnector, timeframe);
  const [searchTerm, setSearchTerm] = useState(initialSearch);

  useEffect(() => {
    setSearchTerm(initialSearch);
  }, [initialSearch]);

  const filteredLogs = logs.filter(log => {
    if (!searchTerm) return true;
    const str = JSON.stringify(log).toLowerCase();
    return str.includes(searchTerm.toLowerCase());
  });

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between mb-6">
        <div>
          <h2 className="text-xl font-bold text-slate-100 uppercase tracking-wider flex items-center gap-2">
            <Database className="w-5 h-5 text-cyan-400" />
            Raw Network Logs
          </h2>
          <p className="text-xs text-slate-500 mt-1">Direct view into Elasticsearch raw ingestion index.</p>
        </div>
        <div className="flex items-center gap-4">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input 
              type="text" 
              placeholder="Search raw logs..." 
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="bg-[#151c2b] border border-slate-700/80 rounded-md py-1.5 pl-9 pr-3 text-xs text-slate-200 outline-none focus:border-cyan-500/50 w-64"
            />
          </div>
        </div>
      </div>

      {error && (
        <div className="mb-4 bg-rose-950/20 border border-rose-500/20 rounded-lg text-rose-400 text-xs px-4 py-2.5">
          Connection error fetching raw logs: {error}
        </div>
      )}

      <div className="flex-1 glass-panel rounded-xl border border-slate-800 overflow-hidden flex flex-col">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#151c2b] border-b border-slate-800 text-slate-400 font-mono">
              <tr>
                <th className="px-4 py-3 font-semibold uppercase tracking-wider">Timestamp</th>
                <th className="px-4 py-3 font-semibold uppercase tracking-wider">Source IP</th>
                <th className="px-4 py-3 font-semibold uppercase tracking-wider">Dest IP</th>
                <th className="px-4 py-3 font-semibold uppercase tracking-wider">Event Type</th>
                <th className="px-4 py-3 font-semibold uppercase tracking-wider">Agent / Host</th>
                <th className="px-4 py-3 font-semibold uppercase tracking-wider">Message / Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
              {loading && filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan="6" className="px-4 py-12 text-center text-slate-500 uppercase tracking-widest">
                    Loading logs...
                  </td>
                </tr>
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan="6" className="px-4 py-12 text-center text-slate-500 uppercase tracking-widest">
                    No logs found matching your criteria.
                  </td>
                </tr>
              ) : (
                filteredLogs.slice(0, 100).map((log, i) => {
                  const ts = new Date(log['@timestamp']).toLocaleString();
                  const src = getSrcIp(log) || '-';
                  const dst = getDstIp(log) || '-';
                  const eventType = getEventType(log);
                  const agent = getAgentName(log);
                  
                  // Extract a snippet for message
                  const msg = getMessage(log);
                  const truncatedMsg = msg.length > 100 ? msg.substring(0, 100) + '...' : msg;

                  return (
                    <tr key={i} className="hover:bg-slate-800/30 transition-colors">
                      <td className="px-4 py-3 whitespace-nowrap text-slate-400">{ts}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-cyan-400">{src}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-emerald-400">{dst}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-amber-400">{eventType}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-violet-400">{agent}</td>
                      <td className="px-4 py-3 text-slate-400 truncate max-w-xs" title={msg}>{truncatedMsg}</td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
        {filteredLogs.length > 100 && (
          <div className="p-3 text-center text-[10px] text-slate-500 uppercase tracking-widest bg-[#151c2b] border-t border-slate-800">
            Showing latest 100 results
          </div>
        )}
      </div>
    </div>
  );
}
