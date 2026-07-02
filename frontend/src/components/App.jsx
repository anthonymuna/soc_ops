import { useState, useCallback, useEffect, useMemo } from 'react'
import { 
  Shield, AlertTriangle, Database, Cpu, Search, Bell, LogOut, 
  Settings, Layers, Map, Activity, Clock, FileText, Crosshair, ChevronDown, User as UserIcon
} from 'lucide-react'
import { useSOC } from './hooks/useSOC'
import { isLoggedIn, logout, getToken, updateUserCards } from './auth'
import LoginPage from './components/LoginPage'
import AlertFeed from './components/AlertFeed'
import MitreHeatmap from './components/MitreHeatmap'
import TimelineChart from './components/TimelineChart'
import MitreFilteredEvents from './components/MitreFilteredEvents'
import TriageQueue from './components/TriageQueue'
import ChatPanel from './components/ChatPanel'

const CONNECTORS = [
  { id: 'wazuh', label: 'Wazuh' },
  { id: 'fortisiem', label: 'FortiSIEM' },
  { id: 'umbrella', label: 'Cisco Umbrella' },
  { id: 'predictive_analysis', label: 'Predictive Analysis' },
  { id: 'threat_intelligence', label: 'Threat Intel' }
];

export default function App() {
  const [authed, setAuthed] = useState(isLoggedIn)
  const [dark, setDark] = useState(true)

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])

  const handleLogout = useCallback(async () => {
    await logout()
    setAuthed(false)
  }, [])
  
  const handleUnauth = useCallback(() => setAuthed(false), [])

  if (!authed) {
    return <LoginPage onLogin={() => setAuthed(true)} />
  }

  return <Dashboard onLogout={handleLogout} onUnauth={handleUnauth} />
}

function Dashboard({ onLogout, onUnauth }) {
  const [tab, setTab] = useState('dashboard')
  const [selectedMitreId, setSelectedMitreId] = useState(null)
  const [selectedConnector, setSelectedConnector] = useState('wazuh')
  const [timeframe, setTimeframe] = useState('live')
  const { health, stats, alerts, history, error, lastTick } = useSOC(10000, onUnauth, selectedConnector, timeframe)
  const [alertFilter, setAlertFilter] = useState('all')

  const filteredAlertsByMitre = useMemo(() => {
    if (!selectedMitreId) return [];

    const techToTactic = {
      'T1046': 'TA0001', 'T1018': 'TA0001', 'T1049': 'TA0001',
      'T1057': 'TA0002', 'T1082': 'TA0002', 'T1083': 'TA0002',
      'T1078': 'TA0003', 'T1110': 'TA0003', 'T1110.001': 'TA0003',
      'T1021': 'TA0006', 'T1041': 'TA0078',
      'T1071': 'TA0004', 'T1105': 'TA0004',
      'T1059': 'TA0005', 'T1068': 'TA0005',
      'T1498': 'TA0007',
    };

    const evtMap = {
      port_scan: 'T1046', brute_force: 'T1110', lateral_movement: 'T1021.002',
      data_exfil: 'T1041', c2_beacon: 'T1071', recon: 'T1018',
    };

    return alerts.filter(alert => {
      let alertTechs = [];
      if (Array.isArray(alert.mitre_id)) alertTechs.push(...alert.mitre_id);
      else if (typeof alert.mitre_id === 'string') alertTechs.push(alert.mitre_id);
      
      if (alertTechs.length === 0) {
        const tech = alert.mitre_technique;
        if (Array.isArray(tech)) {
          alertTechs.push(...tech.filter(x => typeof x === 'string' && x.startsWith('T')));
        } else if (typeof tech === 'string' && tech.startsWith('T')) {
          alertTechs.push(tech);
        }
      }
      
      if (alertTechs.length === 0) {
        const mapped = evtMap[alert.event_type];
        if (mapped) alertTechs.push(mapped);
      }

      if (selectedMitreId.startsWith('TA')) {
        return alertTechs.some(techId => techToTactic[techId] === selectedMitreId);
      } else {
        return alertTechs.includes(selectedMitreId);
      }
    });
  }, [alerts, selectedMitreId]);

  return (
    <div className="min-h-screen flex flex-col bg-[#090d16] text-slate-100 font-sans">
      {/* Top Header */}
      <header className="h-16 bg-[#0e1522] border-b border-slate-800 flex items-center justify-between px-6 shrink-0 z-50">
        
        {/* Left: Brand */}
        <div className="flex items-center gap-3">
          <div className="relative alert-teal-glow rounded-full p-1.5 bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
            <Shield className="w-5 h-5" />
          </div>
          <span className="font-bold text-slate-100 tracking-wider text-sm uppercase">NGAO SOC</span>
        </div>

        {/* Center: Tabs */}
        <div className="hidden md:flex items-center gap-6">
          {[
            { id: 'dashboard', icon: <Layers className="w-4 h-4" />, label: 'Dashboard' },
            { id: 'incidents', icon: <AlertTriangle className="w-4 h-4" />, label: 'Incidents' },
            { id: 'threat_intel', icon: <Activity className="w-4 h-4" />, label: 'Threat Intel' },
            { id: 'hunt', icon: <Crosshair className="w-4 h-4" />, label: 'Hunt' },
            { id: 'reports', icon: <FileText className="w-4 h-4" />, label: 'Reports' }
          ].map(t => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`flex items-center gap-2 pb-1 border-b-2 text-[11px] font-semibold uppercase tracking-widest transition-all ${
                tab === t.id
                  ? 'border-cyan-400 text-cyan-400'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.icon}
              <span>{t.label}</span>
            </button>
          ))}
        </div>

        {/* Right: Controls & Profile */}
        <div className="flex items-center gap-5">
          {/* Connector Selector */}
          <div className="flex items-center gap-2 bg-[#151c2b] border border-slate-800 rounded-md px-3 py-1.5 cursor-pointer relative group">
            <span className="text-[10px] text-slate-400 font-bold uppercase tracking-widest">
              Connector: <span className="text-cyan-400">{CONNECTORS.find(c => c.id === selectedConnector)?.label}</span>
            </span>
            <ChevronDown className="w-3 h-3 text-slate-500" />
            
            {/* Dropdown Menu */}
            <div className="absolute top-full right-0 mt-1 w-48 bg-[#0e1522] border border-slate-700/80 rounded shadow-xl hidden group-hover:block z-50">
              {CONNECTORS.map(c => (
                <div 
                  key={c.id} 
                  onClick={() => setSelectedConnector(c.id)}
                  className={`px-3 py-2 text-xs font-bold uppercase tracking-wider cursor-pointer transition-colors ${
                    selectedConnector === c.id ? 'bg-cyan-500/10 text-cyan-400' : 'text-slate-400 hover:bg-[#151c2b] hover:text-slate-200'
                  }`}
                >
                  {c.label}
                </div>
              ))}
            </div>
          </div>
          
          <div className="flex items-center gap-3 pl-4 border-l border-slate-700/50">
            <div className="w-8 h-8 rounded-full bg-slate-700 flex items-center justify-center text-slate-300">
              <UserIcon className="w-4 h-4" />
            </div>
            <div className="hidden sm:flex flex-col">
              <span className="text-xs font-semibold text-slate-200">SOC Analyst</span>
              <span className="text-[9px] text-slate-500 font-mono">Tier-1 • {new Date().toLocaleTimeString('en-US', { hour12: false })}</span>
            </div>
          </div>
        </div>
      </header>

      {/* Main Body */}
      <div className="flex-1 flex overflow-hidden">
        
        {/* Thin Sidebar */}
        <aside className="w-16 bg-[#0e1522] border-r border-slate-800 flex flex-col items-center py-6 shrink-0 z-40 justify-between">
          <div className="space-y-6">
            {[
              { id: 'dashboard', icon: <Layers className="w-5 h-5" /> },
              { id: 'alerts', icon: <AlertTriangle className="w-5 h-5" /> },
              { id: 'map', icon: <Map className="w-5 h-5" /> },
              { id: 'hunting', icon: <Crosshair className="w-5 h-5" /> },
              { id: 'settings', icon: <Settings className="w-5 h-5" /> },
            ].map(item => (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`w-10 h-10 flex items-center justify-center rounded-xl transition-all ${
                  tab === item.id ? 'bg-cyan-500/20 text-cyan-400 shadow-[0_0_12px_rgba(0,173,181,0.3)]' : 'text-slate-500 hover:text-slate-300 hover:bg-slate-800/50'
                }`}
              >
                {item.icon}
              </button>
            ))}
          </div>
          <button onClick={onLogout} className="w-10 h-10 flex items-center justify-center rounded-xl text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-all">
            <LogOut className="w-5 h-5" />
          </button>
        </aside>

        {/* Content Area */}
        <main className="flex-1 p-6 overflow-y-auto bg-[#090d16]">
          {error && (
            <div className="mb-4 bg-rose-950/20 border border-rose-500/20 rounded-lg text-rose-400 text-xs px-4 py-2.5">
              Connection error: {error}
            </div>
          )}

          {tab === 'dashboard' && (
            <div className="grid grid-cols-12 gap-6 h-full auto-rows-max">
              
              {/* TOP ROW */}
              
              {/* Stats Summary (3 cols) */}
              <div className="col-span-12 lg:col-span-3 glass-panel p-5 rounded-xl border-slate-800 flex flex-col justify-between">
                <div>
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-[0.2em] mb-4">Pipeline Stats</h3>
                  <div className="space-y-4">
                    <div className="flex justify-between items-center border-b border-slate-800/60 pb-2">
                      <span className="text-[10px] text-slate-400 uppercase tracking-widest font-bold">Logs Scanned</span>
                      <span className="text-sm text-cyan-400 font-mono font-bold">{(stats?.logs_scanned ?? 0).toLocaleString()}</span>
                    </div>
                    <div className="flex justify-between items-center border-b border-slate-800/60 pb-2">
                      <span className="text-[10px] text-slate-400 uppercase tracking-widest font-bold">ML Alerts</span>
                      <span className="text-sm text-amber-400 font-mono font-bold">{alerts.length}</span>
                    </div>
                    <div className="flex justify-between items-center border-b border-slate-800/60 pb-2">
                      <span className="text-[10px] text-slate-400 uppercase tracking-widest font-bold">Critical</span>
                      <span className="text-sm text-rose-500 font-mono font-bold">{alerts.filter(a => a.ml_severity === 'critical').length}</span>
                    </div>
                  </div>
                </div>
                <div className="mt-4 pt-4 border-t border-slate-800/60 flex items-center justify-between text-[9px] font-mono">
                  <span className="text-slate-500 uppercase tracking-wider">Status: <span className={health?.es_connected ? 'text-teal-400' : 'text-rose-400'}>{health?.es_connected ? 'Online' : 'Offline'}</span></span>
                  <span className="text-slate-500">{lastTick?.toLocaleTimeString()}</span>
                </div>
              </div>

              {/* Threat Landscape Graph (6 cols) */}
              <div className="col-span-12 lg:col-span-6 glass-panel p-5 rounded-xl border-slate-800 flex flex-col">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-[0.2em]">Threat Landscape & Anomalies</h3>
                  <div className="flex items-center gap-2 bg-[#151c2b] border border-slate-800 rounded px-2 py-1 cursor-pointer">
                    <span className="text-[9px] text-slate-400">Period: <span className="text-slate-200">Last 24 Hours</span></span>
                    <ChevronDown className="w-3 h-3 text-slate-500" />
                  </div>
                </div>
                <div className="flex-1 min-h-[250px]">
                  <TimelineChart history={history} />
                </div>
              </div>

              {/* Live Incident Feed (3 cols) */}
              <div className="col-span-12 lg:col-span-3 glass-panel p-0 rounded-xl border-slate-800 overflow-hidden flex flex-col h-[330px]">
                <AlertFeed alerts={alerts} filter={alertFilter} onFilterChange={setAlertFilter} />
              </div>

              {/* BOTTOM ROW */}
              
              {/* Detailed Mitre Heatmap (6 cols) */}
              <div className="col-span-12 lg:col-span-6 h-[400px]">
                <MitreHeatmap history={alerts} selectedMitreId={selectedMitreId} onSelectMitreId={setSelectedMitreId} />
              </div>

              {/* System Health (3 cols) */}
              <div className="col-span-12 lg:col-span-3 h-[400px]">
                <SystemHealth status={health || {}} logsScanned={stats?.logs_scanned || 0} />
              </div>

              {/* Triage Queue (3 cols) */}
              <div className="col-span-12 lg:col-span-3 h-[400px] overflow-hidden">
                <TriageQueue onUnauth={onUnauth} />
              </div>

            </div>
          )}

          {tab !== 'dashboard' && (
            <div className="flex items-center justify-center h-full text-slate-500 text-sm uppercase tracking-widest font-bold">
              {tab} view under construction
            </div>
          )}
        </main>
      </div>

      {/* Floating ChatPanel (Langchain AI) */}
      <ChatPanel onUnauth={onUnauth} />
    </div>
  )
}
