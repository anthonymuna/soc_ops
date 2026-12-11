import React, { useEffect, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import {
  Activity,
  AlertTriangle,
  Brain,
  Clock,
  Crosshair,
  Globe,
  RefreshCw,
  ShieldCheck,
  Target,
  Zap,
} from 'lucide-react'
import { getToken } from '../auth'
import CommandBrief from './CommandBrief'

const POLL_MS = 60000

const GLOBAL_THREAT_ACTORS = [
  {
    name: 'The Gentlemen',
    category: 'Ransomware / extortion',
    signal: 'Surging',
    relevance: 'Kenya/East Africa exposure',
    assessment: 'No public Kenya victim confirmed. Current reporting shows rapid global ransomware growth, with education, government, telecoms, and healthcare exposed.',
  },
  {
    name: 'Qilin',
    category: 'Ransomware-as-a-service',
    signal: 'High revenue',
    relevance: 'Kenya/East Africa exposure',
    assessment: 'No public Kenya victim confirmed. East African public services, healthcare, education, and financial entities should treat this as a credible opportunistic risk.',
  },
  {
    name: 'ShinyHunters / UNC6040',
    category: 'SaaS data theft / vishing',
    signal: 'Active',
    relevance: 'Kenya/East Africa exposure',
    assessment: 'No public Kenya victim confirmed. Organizations using Salesforce, SSO, helpdesk workflows, or large SaaS integrations are exposed to social-engineering-led data theft.',
  },
  {
    name: 'Salt Typhoon / Volt Typhoon',
    category: 'Telecom and critical infrastructure espionage',
    signal: 'Strategic',
    relevance: 'Monitor closely',
    assessment: 'No public Kenya victim confirmed. East African telecoms, government networks, and critical infrastructure should monitor these China-nexus TTPs.',
  },
  {
    name: 'MuddyWater',
    category: 'Cyber espionage',
    signal: 'Africa reporting',
    relevance: 'Africa-relevant',
    assessment: 'Public reporting describes targeting across Africa. Kenya and East Africa should monitor government, aviation, maritime, telecoms, finance, and diplomatic exposure.',
  },
  {
    name: 'Lazarus / APT38',
    category: 'Financial theft / espionage',
    signal: 'Persistent',
    relevance: 'Kenya/East Africa exposure',
    assessment: 'No public Kenya victim confirmed. Banks, fintech, crypto, software suppliers, and payment platforms remain credible regional exposure areas.',
  },
]

function getRelevanceTone(relevance) {
  if (relevance === 'Africa-relevant') return 'bg-orange-500/10 text-orange-300 border-orange-500/30'
  if (relevance === 'Monitor closely') return 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30'
  return 'bg-amber-500/10 text-amber-300 border-amber-500/30'
}

export default function ExecutiveDashboard({ onUnauth }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [generating, setGenerating] = useState(false)
  const [error, setError] = useState('')

  const loadDashboard = async (showLoading = false) => {
    const token = getToken()
    if (!token) return onUnauth?.()
    if (showLoading) setLoading(true)
    try {
      const response = await fetch('/api/alerts/executive-dashboard/', {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (response.status === 401 || response.status === 403) return onUnauth?.()
      const body = await response.json()
      if (!response.ok) throw new Error(body.detail || body.error || 'Failed to load executive dashboard')
      setData(body)
      setError('')
    } catch (err) {
      setError(err.message || 'Failed to load executive dashboard')
    } finally {
      setLoading(false)
    }
  }

  const regeneratePrediction = async () => {
    const token = getToken()
    if (!token) return onUnauth?.()
    setGenerating(true)
    try {
      const response = await fetch('/api/alerts/predictive-analysis/', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      if (response.status === 401 || response.status === 403) return onUnauth?.()
      const body = await response.json()
      if (!response.ok) throw new Error(body.error || 'Failed to regenerate predictive analysis')
      await loadDashboard(false)
    } catch (err) {
      setError(err.message || 'Failed to regenerate predictive analysis')
    } finally {
      setGenerating(false)
    }
  }

  useEffect(() => {
    loadDashboard(true)
    const timer = setInterval(() => loadDashboard(false), POLL_MS)
    return () => clearInterval(timer)
  }, [])

  if (loading && !data) {
    return (
      <div className="min-h-[420px] flex items-center justify-center text-slate-500">
        <RefreshCw className="w-5 h-5 animate-spin mr-3 text-cyan-400" />
        Loading command dashboard...
      </div>
    )
  }

  if (!data) {
    return <div className="text-rose-400 text-sm">{error || 'Executive dashboard unavailable.'}</div>
  }

  const risk = data.org_risk_score ?? 0
  const riskTone = risk > 70 ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10' : risk >= 40 ? 'text-amber-400 border-amber-500/30 bg-amber-500/10' : 'text-rose-400 border-rose-500/30 bg-rose-500/10'

  return (
    <div className="space-y-6">
      <CommandBrief onUnauth={onUnauth} />
      {Array.isArray(data.correlation_campaigns) && data.correlation_campaigns.length > 0 && (
        <section className="glass-panel rounded-lg p-5">
          <div className="text-xs uppercase tracking-widest font-bold text-cyan-300 mb-3">Correlated Campaigns</div>
          <div className="grid gap-2">
            {data.correlation_campaigns.slice(0, 4).map((row) => (
              <div key={`${row.src_ip}-${row.window_start}`} className="flex flex-wrap justify-between gap-2 text-sm border border-cyan-500/20 rounded px-3 py-2">
                <span className="font-mono text-cyan-200">{row.src_ip}</span>
                <span className="text-slate-300">{row.event_count} events · {(row.techniques || []).slice(0, 3).join(', ') || 'unmapped'}</span>
                <span className="text-amber-300">{Math.round((row.confidence || 0) * 100)}%</span>
              </div>
            ))}
          </div>
        </section>
      )}
      {Array.isArray(data.indicator_hits) && data.indicator_hits.length > 0 && (
        <section className="glass-panel rounded-lg p-5">
          <div className="text-xs uppercase tracking-widest font-bold text-rose-300 mb-3">Indicator Hits</div>
          <div className="grid gap-2">
            {data.indicator_hits.slice(0, 5).map((row) => (
              <div key={`${row.value}-${row.ml_detected_at}`} className="flex flex-wrap justify-between gap-2 text-sm border border-rose-500/20 rounded px-3 py-2">
                <span className="font-mono text-rose-200">{row.value}</span>
                <span className="text-slate-300">{row.field} · {row.ml_severity || 'alert'} · {row.site_id || 'unscoped'}</span>
                <span className="text-slate-400">{row.indicator_name || row.source || 'TAXII'}</span>
              </div>
            ))}
          </div>
        </section>
      )}
      {error && (
        <div className="border border-rose-500/30 bg-rose-500/10 text-rose-300 rounded-lg p-3 text-sm">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <section className={`border rounded-lg p-5 ${riskTone}`}>
          <div className="flex items-center gap-2 text-xs uppercase tracking-widest font-bold opacity-80">
            <ShieldCheck className="w-4 h-4" />
            Org Risk Posture
          </div>
          <div className="text-6xl font-black mt-5">{risk}</div>
          <div className="text-xs mt-3 text-slate-300">100 is stable. Pending decisions, unacknowledged deviations, and critical threat actors reduce the score.</div>
        </section>

        <MetricCard
          icon={<Zap className="w-5 h-5" />}
          label="Pending Decisions"
          value={data.pending_actions.count}
          detail={data.pending_actions.oldest_age_hours === null ? 'No approvals waiting' : `Oldest waiting ${data.pending_actions.oldest_age_hours}h`}
          tone={data.pending_actions.count > 0 ? 'amber' : 'emerald'}
        />

        <MetricCard
          icon={<Crosshair className="w-5 h-5" />}
          label="Active Hunts"
          value={data.hunt_campaigns.active_count}
          detail={`${data.hunt_campaigns.stalled.length} stalled over 7 days`}
          tone={data.hunt_campaigns.stalled.length ? 'amber' : 'cyan'}
        />
      </div>

      <div className="grid grid-cols-1 2xl:grid-cols-2 gap-6">
        <section className="glass-panel border border-slate-800 rounded-lg p-5 bg-[#0d1520]/80">
          <div className="flex items-center justify-between gap-4 mb-4">
            <div className="flex items-center gap-2 text-cyan-400">
              <Brain className="w-5 h-5" />
              <h2 className="text-sm font-bold uppercase tracking-widest">Predictive Analysis</h2>
            </div>
            <button
              onClick={regeneratePrediction}
              disabled={generating}
              className="px-3 py-2 rounded-md bg-cyan-500 text-slate-950 text-xs font-bold uppercase disabled:opacity-50 flex items-center gap-2"
            >
              {generating && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
              Regenerate
            </button>
          </div>
          {data.predictive_analysis ? (
            <>
              <div className="text-[11px] text-slate-500 mb-3">
                Generated {data.predictive_analysis.age_hours}h ago from {data.predictive_analysis.alerts_analyzed} alerts
              </div>
              <div className="prose prose-invert prose-sm max-w-none text-slate-300 max-h-[460px] overflow-auto pr-2">
                <ReactMarkdown>{data.predictive_analysis.analysis}</ReactMarkdown>
              </div>
            </>
          ) : (
            <div className="text-sm text-slate-500">No predictive analysis has been generated yet.</div>
          )}
        </section>

        <section className="glass-panel border border-slate-800 rounded-lg p-5 bg-[#0d1520]/80">
          <div className="flex items-center gap-2 text-cyan-400 mb-4">
            <AlertTriangle className="w-5 h-5" />
            <h2 className="text-sm font-bold uppercase tracking-widest">Baseline Deviations</h2>
          </div>
          <div className="text-4xl font-black text-slate-100 mb-1">{data.baseline_deviations.unacknowledged_count}</div>
          <div className="text-xs text-slate-500 mb-4 uppercase tracking-widest">Unacknowledged behavioral anomalies</div>
          <div className="space-y-3 max-h-[420px] overflow-auto pr-2">
            {data.baseline_deviations.recent.map(item => (
              <div key={item.id} className="border border-slate-800 bg-slate-950/40 rounded-md p-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="font-bold text-sm text-slate-200">{item.title}</div>
                  <SeverityBadge severity={item.severity} />
                </div>
                <div className="text-xs text-slate-500 mt-1">{item.agent_name} - {item.deviation_type} - {new Date(item.detected_at).toLocaleString()}</div>
              </div>
            ))}
            {!data.baseline_deviations.recent.length && <div className="text-sm text-slate-500">No unacknowledged deviations.</div>}
          </div>
        </section>
      </div>

      <div className="grid grid-cols-1 2xl:grid-cols-2 gap-6">
        <section className="glass-panel border border-slate-800 rounded-lg p-5 bg-[#0d1520]/80">
          <div className="flex items-center gap-2 text-cyan-400 mb-4">
            <Clock className="w-5 h-5" />
            <h2 className="text-sm font-bold uppercase tracking-widest">Stalled Hunt Campaigns</h2>
          </div>
          <div className="space-y-3">
            {data.hunt_campaigns.stalled.map(campaign => (
              <div key={campaign.id} className="border border-amber-500/20 bg-amber-500/5 rounded-md p-3">
                <div className="font-bold text-sm text-slate-200">{campaign.name}</div>
                <div className="text-xs text-slate-500 mt-1">
                  Lead: {campaign.lead_analyst__name || 'Unassigned'} - Updated {new Date(campaign.updated_at).toLocaleDateString()} - {campaign.findings_count} findings, {campaign.events_reviewed} events reviewed
                </div>
              </div>
            ))}
            {!data.hunt_campaigns.stalled.length && <div className="text-sm text-slate-500">No stalled active campaigns.</div>}
          </div>
        </section>

        <section className="glass-panel border border-slate-800 rounded-lg p-5 bg-[#0d1520]/80">
          <div className="flex items-center justify-between gap-3 mb-4">
            <div className="flex items-center gap-2 text-cyan-400">
              <Globe className="w-5 h-5" />
              <h2 className="text-sm font-bold uppercase tracking-widest">Global Threat Actor Watch</h2>
            </div>
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-widest">Jul 2026</span>
          </div>
          <div className="space-y-3 max-h-[520px] overflow-auto pr-2">
            {GLOBAL_THREAT_ACTORS.map(actor => (
              <div key={actor.name} className="border border-slate-800 bg-slate-950/40 rounded-md p-3">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="font-bold text-sm text-slate-200">{actor.name}</div>
                    <div className="text-xs text-slate-500 mt-1">{actor.category} - {actor.signal}</div>
                  </div>
                  <span className={`px-2 py-1 rounded border text-[9px] uppercase tracking-widest font-bold whitespace-nowrap ${getRelevanceTone(actor.relevance)}`}>
                    {actor.relevance}
                  </span>
                </div>
                <div className="text-xs text-slate-400 mt-3 leading-relaxed">{actor.assessment}</div>
              </div>
            ))}
          </div>
        </section>
      </div>

      <div className="grid grid-cols-1 2xl:grid-cols-2 gap-6">
        <section className="glass-panel border border-slate-800 rounded-lg p-5 bg-[#0d1520]/80">
          <div className="flex items-center gap-2 text-cyan-400 mb-4">
            <Target className="w-5 h-5" />
            <h2 className="text-sm font-bold uppercase tracking-widest">Internal Threat Actor IPs</h2>
          </div>
          <div className="space-y-3">
            {data.top_threat_actors.map(actor => (
              <div key={actor.ip_address} className="grid grid-cols-[1fr_auto] gap-4 border border-slate-800 bg-slate-950/40 rounded-md p-3">
                <div>
                  <div className="font-mono text-sm text-slate-200">{actor.ip_address}</div>
                  <div className="text-xs text-slate-500">{actor.country || 'Unknown'} - {actor.attacker_type || 'unknown'} - {actor.total_events} events</div>
                </div>
                <ScoreBar score={actor.composite_threat_score} />
              </div>
            ))}
            {!data.top_threat_actors.length && <div className="text-sm text-slate-500">No high-confidence threat actors.</div>}
          </div>
        </section>
      </div>

      <footer className="border border-slate-800 rounded-lg bg-[#0d1520]/80 p-4 flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 text-slate-400 text-xs uppercase tracking-widest font-bold mr-2">
          <Activity className="w-4 h-4 text-cyan-400" />
          Connector Health
        </div>
        {Object.entries(data.connector_health || {}).map(([name, health]) => (
          <ConnectorPill key={name} name={name} health={health} />
        ))}
      </footer>
    </div>
  )
}

function MetricCard({ icon, label, value, detail, tone }) {
  const tones = {
    amber: 'text-amber-400 border-amber-500/20 bg-amber-500/5',
    emerald: 'text-emerald-400 border-emerald-500/20 bg-emerald-500/5',
    cyan: 'text-cyan-400 border-cyan-500/20 bg-cyan-500/5',
  }
  return (
    <section className={`border rounded-lg p-5 ${tones[tone] || tones.cyan}`}>
      <div className="flex items-center gap-2 text-xs uppercase tracking-widest font-bold opacity-80">{icon}{label}</div>
      <div className="text-5xl font-black mt-5">{value}</div>
      <div className="text-xs mt-3 text-slate-300">{detail}</div>
    </section>
  )
}

function SeverityBadge({ severity }) {
  const value = String(severity || 'medium').toLowerCase()
  const cls = value === 'critical' ? 'bg-rose-500/15 text-rose-300' : value === 'high' ? 'bg-amber-500/15 text-amber-300' : 'bg-cyan-500/15 text-cyan-300'
  return <span className={`px-2 py-1 rounded text-[10px] uppercase tracking-widest font-bold ${cls}`}>{value}</span>
}

function ScoreBar({ score }) {
  const value = Math.max(0, Math.min(100, Number(score) || 0))
  return (
    <div className="w-32">
      <div className="text-right text-xs font-bold text-cyan-300">{value}</div>
      <div className="h-1.5 bg-slate-800 rounded overflow-hidden mt-1">
        <div className="h-full bg-cyan-400" style={{ width: `${value}%` }} />
      </div>
    </div>
  )
}

function ConnectorPill({ name, health }) {
  const status = health?.status || 'unknown'
  const cls = status === 'healthy' ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30' : status === 'degraded' ? 'bg-amber-500/10 text-amber-300 border-amber-500/30' : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
  const age = health?.age_minutes === null || health?.age_minutes === undefined ? 'no recent heartbeat' : `${health.age_minutes}m since last alert`
  return <span title={age} className={`border rounded-full px-3 py-1 text-[11px] uppercase tracking-widest font-bold ${cls}`}>{name}: {status}</span>
}
