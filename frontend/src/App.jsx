import { useState, useCallback, useEffect, useMemo } from 'react'
import { 
  Shield, AlertTriangle, Database, Cpu, Search, Bell, LogOut, 
  Settings, Layers, Map, Activity, Clock, FileText, Crosshair, ChevronDown, User as UserIcon, Brain, BarChart2, Menu, X, Target
} from 'lucide-react'
import { useSOC } from './hooks/useSOC'
import { isLoggedIn, logout, getToken, updateUserCards, getUserProfile, refreshUserProfile } from './auth'
import LoginPage from './components/LoginPage'
import AlertFeed from './components/AlertFeed'
import MitreHeatmap from './components/MitreHeatmap'
import TimelineChart from './components/TimelineChart'
import MitreFilteredEvents from './components/MitreFilteredEvents'
import TriageQueue from './components/TriageQueue'
import ChatPanel from './components/ChatPanel'
import ThreatIntelligence from './components/ThreatIntelligence'
import CriticalThreats from './components/CriticalThreats'
import ThreatHunting from './components/ThreatHunting'
import PredictiveAnalysis from './components/PredictiveAnalysis'
import CommandBrief from './components/CommandBrief'
import Campaigns from './components/Campaigns'
import ReportGenerator from './components/ReportGenerator'
import SettingsView from './components/Settings'
import ThreatMap from './components/ThreatMap'
import AssetRegistry from './components/AssetRegistry'
import ManagementDashboard from './components/ManagementDashboard'
import ExecutiveDashboard from './components/ExecutiveDashboard'

import InvestigationModal from './components/InvestigationModal'
import { getAgentName, getSrcIp, getDstIp, getAlertId } from './utils/fieldExtractor'

const CONNECTORS = [
  { id: 'wazuh', label: 'Wazuh' },
  { id: 'collector', label: 'Unit Collector' },
  // { id: 'fortisiem', label: 'FortiSIEM' },
  // { id: 'umbrella', label: 'Cisco Umbrella' },
  // { id: 'predictive_analysis', label: 'Predictive Analysis' },
  // { id: 'threat_intelligence', label: 'Threat Intel' }
];

const SENIOR_RANKS = ['MAJ', 'LT COL', 'COL', 'BRIG', 'MAJ GEN', 'LT GEN', 'GEN'];
const DASHBOARD_VIEW_KEY = 'ngao_dashboard_view';

function isExecutiveUser(userProfile) {
  const role = String(userProfile?.role || '').toLowerCase()
  return role.includes('executive') || role.includes('management') || role.includes('command')
}

function canAccessExecutiveDashboard(userProfile) {
  const rank = String(userProfile?.rank || '').toUpperCase().trim()
  return isExecutiveUser(userProfile) || SENIOR_RANKS.includes(rank) || Boolean(userProfile?.is_staff)
}

export default function App() {
  const [authed, setAuthed] = useState(isLoggedIn)
  const [userProfile, setUserProfile] = useState(getUserProfile)
  const [profileReady, setProfileReady] = useState(!isLoggedIn())
  const [dashboardView, setDashboardView] = useState(() => sessionStorage.getItem(DASHBOARD_VIEW_KEY) || null)
  const [dark, setDark] = useState(true)

  useEffect(() => {
    const theme = localStorage.getItem('theme');
    if (theme === 'light') {
      document.documentElement.classList.remove('dark');
    } else {
      document.documentElement.classList.add('dark');
    }
  }, [])

  const handleLogout = useCallback(async () => {
    await logout()
    setUserProfile(null)
    setProfileReady(true)
    setDashboardView(null)
    sessionStorage.removeItem(DASHBOARD_VIEW_KEY)
    setAuthed(false)
  }, [])
  
  const handleUnauth = useCallback(() => setAuthed(false), [])

  useEffect(() => {
    if (!authed) {
      setProfileReady(true)
      return
    }

    let cancelled = false
    setProfileReady(false)
    refreshUserProfile()
      .then(profile => {
        if (!cancelled) setUserProfile(profile || getUserProfile())
      })
      .catch(() => {
        if (!cancelled) setUserProfile(getUserProfile())
      })
      .finally(() => {
        if (!cancelled) setProfileReady(true)
      })

    return () => {
      cancelled = true
    }
  }, [authed])

  useEffect(() => {
    if (!authed || !profileReady || !userProfile) return

    if (!canAccessExecutiveDashboard(userProfile)) {
      setDashboardView('analyst')
      sessionStorage.removeItem(DASHBOARD_VIEW_KEY)
      return
    }

    const storedView = sessionStorage.getItem(DASHBOARD_VIEW_KEY)
    if (storedView === 'executive' || storedView === 'analyst') {
      setDashboardView(storedView)
      return
    }

    const defaultView = isExecutiveUser(userProfile) ? 'executive' : 'analyst'
    setDashboardView(defaultView)
    sessionStorage.setItem(DASHBOARD_VIEW_KEY, defaultView)
  }, [authed, profileReady, userProfile])

  const handleDashboardViewChange = useCallback((view) => {
    setDashboardView(view)
    sessionStorage.setItem(DASHBOARD_VIEW_KEY, view)
  }, [])

  // Auto-logout due to inactivity (15 minutes)
  useEffect(() => {
    if (!authed) return;

    let timeoutId;
    const INACTIVITY_LIMIT = 15 * 60 * 1000; // 15 minutes

    const resetTimer = () => {
      if (timeoutId) clearTimeout(timeoutId);
      timeoutId = setTimeout(() => {
        handleLogout();
        alert("You have been automatically signed out due to inactivity for security purposes.");
      }, INACTIVITY_LIMIT);
    };

    // Initialize timer
    resetTimer();

    // Listeners for user interaction
    const events = ['mousedown', 'mousemove', 'keypress', 'scroll', 'touchstart'];
    
    // Use throttling to prevent excessive reset calls if needed, but a simple clear/set is fine.
    const handleActivity = () => resetTimer();

    events.forEach(event => document.addEventListener(event, handleActivity));

    return () => {
      if (timeoutId) clearTimeout(timeoutId);
      events.forEach(event => document.removeEventListener(event, handleActivity));
    };
  }, [authed, handleLogout]);

  if (!authed) {
    return <LoginPage onLogin={() => { setProfileReady(false); setAuthed(true) }} />
  }

  if (!profileReady) {
    return (
      <div className="min-h-screen bg-[#090d16] text-slate-400 flex items-center justify-center text-xs uppercase tracking-widest">
        Loading access profile...
      </div>
    )
  }

  const canSwitchDashboards = canAccessExecutiveDashboard(userProfile)
  const effectiveDashboardView = canSwitchDashboards ? (dashboardView || (isExecutiveUser(userProfile) ? 'executive' : 'analyst')) : 'analyst'

  if (canSwitchDashboards && effectiveDashboardView === 'executive') {
    return (
      <ExecutiveShell
        onLogout={handleLogout}
        onUnauth={handleUnauth}
        userProfile={userProfile}
        currentView={effectiveDashboardView}
        onSwitchView={handleDashboardViewChange}
      />
    )
  }

  return (
    <Dashboard
      onLogout={handleLogout}
      onUnauth={handleUnauth}
      canSwitchDashboards={canSwitchDashboards}
      currentView={effectiveDashboardView}
      onSwitchView={handleDashboardViewChange}
    />
  )
}

function DashboardLogoSwitcher({ currentView, onSwitchView, compact = false }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="relative group">
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        className="flex items-center gap-3 rounded-lg p-1.5 hover:bg-slate-800/60 transition-colors"
        title="Switch dashboard view"
      >
        <img src="/logo.jpeg" alt="NGAO SOC" className="w-9 h-9 rounded-full object-cover border border-cyan-500/30" />
        {!compact && (
          <div className="text-left">
            <div className="font-bold text-slate-100 tracking-wider text-sm uppercase">NGAO SOC</div>
            <div className="text-[10px] uppercase tracking-widest text-slate-500">{currentView === 'executive' ? 'Executive View' : 'Analyst View'}</div>
          </div>
        )}
        <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
      </button>

      <div className={`absolute left-0 top-full mt-2 w-56 max-w-[calc(100vw-1rem)] bg-[#0e1522] border border-slate-700/80 rounded-lg shadow-xl z-50 overflow-hidden ${open ? 'block' : 'hidden group-hover:block'}`}>
        {[
          { id: 'executive', label: 'Executive Dashboard' },
          { id: 'analyst', label: 'Analyst Dashboard' },
        ].map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => { onSwitchView(item.id); setOpen(false) }}
            className={`w-full text-left px-3 py-2.5 text-xs font-bold uppercase tracking-wider transition-colors ${
              currentView === item.id ? 'bg-cyan-500/10 text-cyan-400' : 'text-slate-400 hover:bg-[#151c2b] hover:text-slate-100'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>
    </div>
  )
}

function ExecutiveShell({ onLogout, onUnauth, userProfile, currentView, onSwitchView }) {
  const nameParts = userProfile?.name?.trim().split(' ') || []
  const surname = nameParts.length > 1 ? nameParts[nameParts.length - 1] : nameParts[0] || 'Executive'
  const displayName = `${userProfile?.rank || 'Command'} ${surname}`

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 font-sans">
      <header className="min-h-16 bg-[#0e1522] border-b border-slate-800 flex items-center justify-between gap-3 px-3 sm:px-6 py-2">
        <DashboardLogoSwitcher currentView={currentView} onSwitchView={onSwitchView} />

        <div className="flex items-center gap-4">
          <div className="hidden sm:block text-right">
            <div className="text-xs font-bold text-slate-200">{displayName}</div>
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Leadership Access</div>
          </div>
          <button
            onClick={onLogout}
            className="flex items-center gap-2 px-3 py-2 rounded-md border border-slate-700 text-xs font-bold uppercase tracking-widest text-slate-300 hover:text-rose-300 hover:border-rose-500/50"
          >
            <LogOut className="w-4 h-4" />
            <span className="hidden sm:inline">Logout</span>
          </button>
        </div>
      </header>

      <main className="p-3 sm:p-4 lg:p-6 max-w-7xl mx-auto overflow-x-hidden">
        <ExecutiveDashboard onUnauth={onUnauth} />
      </main>
    </div>
  )
}

function Dashboard({ onLogout, onUnauth, canSwitchDashboards = false, currentView = 'analyst', onSwitchView }) {
  const [tab, setTab] = useState('dashboard')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [selectedMitreId, setSelectedMitreId] = useState(null)
  const [selectedConnector, setSelectedConnector] = useState('wazuh')
  const [selectedSite, setSelectedSite] = useState('')
  const [sites, setSites] = useState([])
  const timeframe = 'all_time'
  const [rawLogSearchTerm, setRawLogSearchTerm] = useState('')
  const { health, stats, alerts, history, error, lastTick } = useSOC(10000, onUnauth, selectedConnector, timeframe, selectedSite)
  const [alertFilter, setAlertFilter] = useState('all')
  const [savedAlerts, setSavedAlerts] = useState(new Set())
  const [selectedIncidentDetails, setSelectedIncidentDetails] = useState(null)
  const userProfile = getUserProfile()
  const navigationTabs = [
    { id: 'dashboard', icon: <Layers className="w-4 h-4" />, label: 'Dashboard' },
    { id: 'incidents', icon: <AlertTriangle className="w-4 h-4" />, label: 'Incidents' },
    { id: 'critical_threats', icon: <Shield className="w-4 h-4" />, label: 'Critical Threats' },
    { id: 'command_brief', icon: <Shield className="w-4 h-4" />, label: 'Command Brief' },
    { id: 'campaigns', icon: <Target className="w-4 h-4" />, label: 'Campaigns' },
    { id: 'predictive_analysis', icon: <Brain className="w-4 h-4" />, label: 'Predictive Analysis' },
    { id: 'threat_intel', icon: <Activity className="w-4 h-4" />, label: 'Threat Intel' },
    { id: 'hunt', icon: <Crosshair className="w-4 h-4" />, label: 'Hunt' },
    { id: 'assets', icon: <Database className="w-4 h-4" />, label: 'Assets' },
    { id: 'reports', icon: <FileText className="w-4 h-4" />, label: 'Reports' },
    { id: 'management', icon: <BarChart2 className="w-4 h-4" />, label: 'Management' },
  ]

  useEffect(() => {
    const token = getToken()
    if (!token) return
    fetch('/api/reports/sites/', { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : [])
      .then(setSites)
      .catch(() => setSites([]))
  }, [])
  
  const getDisplayName = () => {
    if (!userProfile) return 'SOC Analyst'
    const nameParts = userProfile.name?.trim().split(' ') || []
    const surname = nameParts.length > 1 ? nameParts[nameParts.length - 1] : nameParts[0] || 'Analyst'
    return `${userProfile.rank || 'SOC'} ${surname}`
  }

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

  const handleInvestigate = useCallback((alert) => {
    setSelectedIncidentDetails(alert);
  }, [])

  const handleSaveIncident = useCallback(async (alert) => {
    const alertId = getAlertId(alert);
    const token = getToken();
    if (!token) return;
    
    try {
      const resp = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/feedback/`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          label: 'threat',
          comment: `Investigation: ${alert.explanation || alert.message || 'Identified as ML anomaly.'}`
        })
      });
      if (resp.ok) {
        setSavedAlerts(prev => {
          const next = new Set(prev)
          next.add(alertId)
          return next
        })
      }
    } catch (e) {
      console.error("Failed to save alert:", e);
    }
  }, []);

  useEffect(() => {
    if (tab !== 'incidents') return;
    const unsaved = alerts.filter(a => !savedAlerts.has(getAlertId(a)));
    if (unsaved.length > 0) {
      unsaved.forEach(a => handleSaveIncident(a));
    }
  }, [alerts, savedAlerts, tab, handleSaveIncident]);

  return (
    <div className="min-h-screen flex flex-col bg-[#090d16] text-slate-100 font-sans overflow-x-hidden">
      {/* Top Header */}
      <header className="relative min-h-16 bg-[#0e1522] border-b border-slate-800 flex items-center justify-between gap-2 px-3 sm:px-6 py-2 shrink-0 z-50">
        
        {/* Left: Brand */}
        {canSwitchDashboards ? (
          <DashboardLogoSwitcher currentView={currentView} onSwitchView={onSwitchView} compact />
        ) : (
          <div className="flex items-center gap-3">
            <div className="relative alert-teal-glow rounded-full p-1.5 bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
              <Shield className="w-5 h-5" />
            </div>
            <span className="font-bold text-slate-100 tracking-wider text-sm uppercase">NGAO SOC</span>
          </div>
        )}

        {/* Center: Tabs */}
        <div className="hidden 2xl:flex items-center gap-4">
          {navigationTabs.map(t => (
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
        <div className="flex items-center gap-2 lg:gap-4 min-w-0">
          {/* Connector Selector */}
          <div className="hidden lg:flex items-center gap-2 bg-[#151c2b] border border-slate-800 rounded-md px-3 py-1.5 cursor-pointer relative group">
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

          <select
            value={selectedSite}
            onChange={(e) => setSelectedSite(e.target.value)}
            className="hidden xl:block max-w-36 bg-[#151c2b] border border-slate-800 rounded-md px-3 py-1.5 text-[10px] text-cyan-400 font-bold uppercase tracking-widest outline-none"
          >
            <option value="">All Sites</option>
            {sites.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
          </select>


          <div className="hidden sm:flex items-center gap-3 lg:pl-4 lg:border-l border-slate-700/50">
            <div className="w-8 h-8 rounded-full bg-slate-700 flex items-center justify-center text-slate-300">
              <UserIcon className="w-4 h-4" />
            </div>
            <div className="hidden sm:flex flex-col">
              <span className="text-xs font-semibold text-slate-200">{getDisplayName()}</span>
              <span className="text-[9px] text-slate-500 font-mono">Tier-1 • {new Date().toLocaleTimeString('en-US', { hour12: false })}</span>
            </div>
          </div>
          <button type="button" onClick={() => setMobileNavOpen(v => !v)}
                  className="2xl:hidden w-10 h-10 inline-flex items-center justify-center rounded-lg border border-slate-700 text-slate-300 hover:text-cyan-400 hover:border-cyan-500/50"
                  aria-label="Toggle navigation" aria-expanded={mobileNavOpen}>
            {mobileNavOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>

        {mobileNavOpen && (
          <div className="absolute top-full inset-x-0 2xl:hidden bg-[#0e1522] border-b border-slate-700 shadow-2xl p-3 sm:p-4">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2">
              {navigationTabs.map(t => (
                <button key={t.id} onClick={() => { setTab(t.id); setMobileNavOpen(false) }}
                        className={`flex items-center gap-2 rounded-lg px-3 py-3 text-left text-[10px] font-bold uppercase tracking-wider ${tab === t.id ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30' : 'bg-slate-900/50 text-slate-400 border border-slate-800'}`}>
                  {t.icon}<span>{t.label}</span>
                </button>
              ))}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 mt-3 lg:hidden">
              <select value={selectedConnector} onChange={e => setSelectedConnector(e.target.value)} className="responsive-control">
                {CONNECTORS.map(c => <option key={c.id} value={c.id}>{c.label}</option>)}
              </select>
              <select value={selectedSite} onChange={e => setSelectedSite(e.target.value)} className="responsive-control xl:hidden">
                <option value="">All Sites</option>{sites.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
              </select>
            </div>
          </div>
        )}
      </header>

      {/* Main Body */}
      <div className="flex-1 flex min-w-0 overflow-hidden">
        
        {/* Thin Sidebar */}
        <aside className="hidden sm:flex w-16 bg-[#0e1522] border-r border-slate-800 flex-col items-center py-6 shrink-0 z-40 justify-between">
          <div className="space-y-6">
            {[
              { id: 'dashboard', icon: <Layers className="w-5 h-5" /> },
              { id: 'map', icon: <Map className="w-5 h-5" /> },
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
        <main className="flex-1 min-w-0 p-3 pb-24 sm:p-4 sm:pb-4 lg:p-6 overflow-y-auto overflow-x-hidden bg-[#090d16]">
          {error && (
            <div className="mb-4 bg-rose-950/20 border border-rose-500/20 rounded-lg text-rose-400 text-xs px-4 py-2.5">
              Connection error: {error}
            </div>
          )}

          {tab === 'dashboard' && (
            <div className="grid grid-cols-12 gap-3 sm:gap-4 lg:gap-6 auto-rows-max">
              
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
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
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
              <div className="col-span-12 lg:col-span-3 glass-panel p-0 rounded-xl border-slate-800 overflow-hidden flex flex-col h-[300px] sm:h-[330px]">
                <AlertFeed alerts={alerts} filter={alertFilter} onFilterChange={setAlertFilter} />
              </div>

              {/* BOTTOM ROW */}
              
              {/* Detailed Mitre Heatmap (6 cols) */}
              <div className="col-span-12 lg:col-span-6 min-h-[340px] sm:h-[400px]">
                <MitreHeatmap history={alerts} selectedMitreId={selectedMitreId} onSelectMitreId={setSelectedMitreId} />
              </div>

              {/* MITRE Filtered Events (3 cols) */}
              <div className="col-span-12 lg:col-span-3 min-h-[340px] sm:h-[400px]">
                <MitreFilteredEvents 
                  selectedMitreId={selectedMitreId} 
                  onClearFilter={() => setSelectedMitreId(null)} 
                  filteredAlerts={filteredAlertsByMitre} 
                />
              </div>

              {/* Triage Queue (3 cols) */}
              <div className="col-span-12 lg:col-span-3 min-h-[340px] sm:h-[400px] overflow-hidden">
                <TriageQueue onUnauth={onUnauth} />
              </div>

            </div>
          )}

          {(tab === 'incidents' || tab === 'alerts') && (
            <div className="space-y-6 h-full flex flex-col">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold text-slate-100 uppercase tracking-wider">Discovered Threats & Anomalies</h2>
                  <p className="text-xs text-slate-500 mt-1">Real-time alerts generated by Machine Learning detectors and SIEM integrations.</p>
                </div>
                <div className="flex items-center gap-2 bg-[#151c2b] border border-slate-800 rounded px-3 py-1.5 cursor-pointer w-full sm:w-auto">
                  <span className="text-[10px] text-slate-400 font-bold uppercase tracking-widest">Filter Severity:</span>
                  <select 
                    value={alertFilter} 
                    onChange={(e) => setAlertFilter(e.target.value)}
                    className="bg-transparent text-cyan-400 font-bold text-xs uppercase outline-none cursor-pointer border-none"
                  >
                    <option value="all">ALL SEVERITIES</option>
                    <option value="critical">CRITICAL</option>
                    <option value="high">HIGH</option>
                    <option value="medium">MEDIUM</option>
                    <option value="low">LOW</option>
                  </select>
                </div>
              </div>
              
              <div className="flex-1 glass-panel p-3 sm:p-4 lg:p-6 rounded-xl border-slate-800 overflow-y-auto">
                <div className="grid grid-cols-12 gap-6 h-full">
                  <div className="col-span-12 lg:col-span-8 flex flex-col h-full">
                    {/* Active Threats List */}
                    <div className="overflow-y-auto flex-1 space-y-4 pr-2 max-h-[70vh]">
                      {alerts.filter(a => alertFilter === 'all' || a.ml_severity === alertFilter).length === 0 ? (
                        <div className="py-20 text-center text-slate-500 font-mono text-sm uppercase tracking-widest">
                          No matching threats found.
                        </div>
                      ) : (
                        alerts.filter(a => alertFilter === 'all' || a.ml_severity === alertFilter).map((a, i) => {
                          const rawTs = a.ml_detected_at || a['@timestamp'] || ''
                          const ts = new Date(rawTs).toLocaleString()
                          const sev = a.ml_severity || 'info'
                          
                          return (
                            <div key={i} className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 hover:border-cyan-500/20 hover:shadow-lg transition-all flex flex-col md:flex-row md:items-center justify-between gap-4">
                              <div className="flex items-start gap-4">
                                <div className={`p-2 rounded-lg border shrink-0 ${
                                  sev === 'critical' ? 'bg-[#ff2e63]/10 border-[#ff2e63]/30 text-[#ff2e63]' :
                                  sev === 'high' ? 'bg-[#f9d342]/10 border-[#f9d342]/30 text-[#f9d342]' :
                                  sev === 'medium' ? 'bg-violet-500/10 border-violet-500/30 text-violet-400' :
                                  'bg-cyan-500/10 border-cyan-500/30 text-cyan-400'
                                }`}>
                                  <AlertTriangle className="w-5 h-5" />
                                </div>
                                <div className="space-y-1">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="text-xs font-mono font-bold text-slate-400">{a.mitre_id || 'T1059'}</span>
                                    <span className="text-sm font-semibold text-slate-100">{a.event_type || 'Anomaly Detection'}</span>
                                    <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border uppercase tracking-wider font-mono ${
                                      sev === 'critical' ? 'bg-[#ff2e63]/10 border-[#ff2e63]/25 text-[#ff2e63]' :
                                      sev === 'high' ? 'bg-[#f9d342]/10 border-[#f9d342]/25 text-[#f9d342]' :
                                      sev === 'medium' ? 'bg-violet-500/10 border-violet-500/25 text-violet-400' :
                                      'bg-cyan-500/10 border-cyan-500/25 text-cyan-400'
                                    }`}>{sev}</span>
                                  </div>
                                  <p className="text-xs text-slate-400 leading-relaxed font-mono">{a.explanation || a.message || 'Anomaly detected in system logstream.'}</p>
                                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] sm:text-xs font-bold text-slate-500 uppercase tracking-wider sm:tracking-widest mt-2">
                                    <span>Source IP: <span className="text-slate-300 font-mono">{getSrcIp(a) || 'N/A'}</span></span>
                                    {getDstIp(a) && <span>Dest IP: <span className="text-slate-300 font-mono">{getDstIp(a)}</span></span>}
                                    <span>Agent: <span className="text-slate-300 font-mono">{getAgentName(a)}</span></span>
                                    <span>Time: <span className="text-slate-300 font-mono">{ts}</span></span>
                                  </div>
                                </div>
                              </div>
                              <div className="flex items-center gap-2 shrink-0 md:self-center">
                                <button 
                                  onClick={() => handleInvestigate(a)}
                                  className="bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 hover:border-cyan-400 text-cyan-400 text-[10px] font-bold tracking-wider uppercase px-3 py-1.5 rounded transition-all"
                                >
                                  Investigate
                                </button>
                                {savedAlerts.has(getAlertId(a)) && (
                                  <span className="bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[10px] font-bold tracking-wider uppercase px-3 py-1.5 rounded flex items-center gap-1">
                                    ✓ Saved
                                  </span>
                                )}
                              </div>
                            </div>
                          )
                        })
                      )}
                    </div>
                  </div>
                  
                  {/* Sidebar stats/insights (4 cols) */}
                  <div className="col-span-12 lg:col-span-4 space-y-6">
                    <div className="bg-slate-900/30 border border-slate-800 rounded-xl p-5 space-y-4">
                      <h3 className="text-xs font-bold text-slate-300 uppercase tracking-widest">Severity Distribution</h3>
                      <div className="space-y-3 pt-2">
                        {[
                          { label: 'Critical', count: alerts.filter(a => a.ml_severity === 'critical').length, color: 'bg-rose-500', text: 'text-rose-400' },
                          { label: 'High', count: alerts.filter(a => a.ml_severity === 'high').length, color: 'bg-orange-500', text: 'text-orange-400' },
                          { label: 'Medium', count: alerts.filter(a => a.ml_severity === 'medium').length, color: 'bg-violet-500', text: 'text-violet-400' },
                          { label: 'Low', count: alerts.filter(a => a.ml_severity === 'low').length, color: 'bg-emerald-500', text: 'text-emerald-400' },
                        ].map((sev, idx) => (
                          <div key={idx} className="flex items-center justify-between text-xs">
                            <span className="text-slate-400">{sev.label}</span>
                            <div className="flex items-center gap-2">
                              <span className={`font-mono font-semibold ${sev.text}`}>{sev.count}</span>
                              <div className="w-24 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                                <div 
                                  className={`${sev.color} h-full`}
                                  style={{ width: `${alerts.length > 0 ? (sev.count / alerts.length) * 100 : 0}%` }}
                                />
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                    
                    <div className="bg-slate-900/30 border border-slate-800 rounded-xl p-5 space-y-3">
                      <h3 className="text-xs font-bold text-slate-300 uppercase tracking-widest">TTP Techniques</h3>
                      <div className="flex flex-wrap gap-2 pt-2">
                        {Array.from(new Set(alerts.flatMap(a => Array.isArray(a.mitre_id) ? a.mitre_id : [a.mitre_id]).filter(Boolean))).slice(0, 10).map((tech, idx) => (
                          <span key={idx} className="bg-slate-800/80 border border-slate-700/60 text-slate-300 px-2 py-1 rounded text-[10px] font-mono">
                            {tech}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'critical_threats' && (
            <CriticalThreats 
              alerts={alerts} 
              connector={selectedConnector} 
              userProfile={userProfile} 
            />
          )}

          {tab === 'threat_intel' && (
            <ThreatIntelligence onUnauth={onUnauth} />
          )}

          {tab === 'command_brief' && (
            <CommandBrief onUnauth={onUnauth} />
          )}

          {tab === 'campaigns' && (
            <Campaigns onUnauth={onUnauth} site={selectedSite} />
          )}

          {tab === 'predictive_analysis' && (
            <PredictiveAnalysis onUnauth={onUnauth} />
          )}

          {tab === 'hunt' && (
            <ThreatHunting onUnauth={onUnauth} />
          )}

          {tab === 'reports' && (
            <ReportGenerator onUnauth={onUnauth} />
          )}

          {tab === 'assets' && (
            <AssetRegistry onUnauth={onUnauth} />
          )}

          {tab === 'management' && (
            <ManagementDashboard onUnauth={onUnauth} />
          )}

          {tab === 'map' && (
            <ThreatMap />
          )}



          {tab === 'settings' && (
            <SettingsView onUnauth={onUnauth} />
          )}

          {tab !== 'dashboard' && tab !== 'incidents' && tab !== 'raw_logs' && tab !== 'map' && tab !== 'alerts' && tab !== 'threat_intel' && tab !== 'hunt' && tab !== 'command_brief' && tab !== 'campaigns' && tab !== 'predictive_analysis' && tab !== 'reports' && tab !== 'assets' && tab !== 'management' && tab !== 'settings' && (
            <div className="flex items-center justify-center h-full text-slate-500 text-sm uppercase tracking-widest font-bold">
              {tab} view under construction
            </div>
          )}
        </main>
      </div>

      <nav className="sm:hidden fixed bottom-0 inset-x-0 z-50 h-16 bg-[#0e1522]/95 backdrop-blur border-t border-slate-800 flex items-center justify-around px-2 safe-bottom">
        {[{ id: 'dashboard', icon: <Layers className="w-5 h-5" />, label: 'Home' }, { id: 'incidents', icon: <AlertTriangle className="w-5 h-5" />, label: 'Alerts' }, { id: 'map', icon: <Map className="w-5 h-5" />, label: 'Map' }, { id: 'settings', icon: <Settings className="w-5 h-5" />, label: 'Settings' }].map(item => (
          <button key={item.id} onClick={() => setTab(item.id)} className={`flex min-w-14 flex-col items-center gap-1 text-[9px] uppercase tracking-wider ${tab === item.id ? 'text-cyan-400' : 'text-slate-500'}`}>{item.icon}<span>{item.label}</span></button>
        ))}
        <button onClick={onLogout} className="flex min-w-14 flex-col items-center gap-1 text-[9px] uppercase tracking-wider text-rose-400"><LogOut className="w-5 h-5" /><span>Logout</span></button>
      </nav>

      {/* Floating ChatPanel (Langchain AI) */}
      <ChatPanel onUnauth={onUnauth} />

      {/* Investigation Details Modal */}
      <InvestigationModal 
        alert={selectedIncidentDetails} 
        onClose={() => setSelectedIncidentDetails(null)} 
      />
    </div>
  )
}
