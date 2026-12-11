import { useCallback, useEffect, useState } from 'react'
import { Crosshair, RefreshCw, Radio, Shield } from 'lucide-react'
import { fetchJson, ML_API } from '../hooks/useSOC'

export default function Campaigns({ onUnauth, site = '' }) {
  const [campaigns, setCampaigns] = useState([])
  const [agents, setAgents] = useState([])
  const [indicators, setIndicators] = useState([])
  const [hits, setHits] = useState([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)
  const [syncing, setSyncing] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const siteQs = site ? `?site=${encodeURIComponent(site)}` : ''
      const [camp, agent, intel] = await Promise.all([
        fetchJson(`${ML_API}/alerts/campaigns/${siteQs}`, onUnauth),
        fetchJson(`${ML_API}/alerts/wazuh/agents/${siteQs}`, onUnauth),
        fetchJson(`${ML_API}/alerts/ti/indicators/`, onUnauth),
      ])
      setCampaigns(camp.campaigns || [])
      setHits(camp.indicator_hits || [])
      setAgents(agent.agents || [])
      setIndicators(intel.indicators || [])
      setError('')
    } catch (err) {
      setError(err.message || 'Failed to load campaigns')
    } finally {
      setLoading(false)
    }
  }, [onUnauth, site])

  useEffect(() => { load() }, [load])

  const syncTaxii = async () => {
    setSyncing(true)
    setNotice('')
    try {
      const token = (await import('../auth')).getToken()
      const response = await fetch(`${ML_API}/alerts/ti/taxii/`, {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
      const body = await response.json()
      if (!response.ok) throw new Error(body.error || body.detail || 'TAXII sync failed')
      if (body.skipped) setNotice(body.reason || 'TAXII is not configured')
      else if (body.error) setNotice(body.error)
      else setNotice(`Imported ${body.imported || 0} indicators`)
      await load()
    } catch (err) {
      setNotice(err.message || 'TAXII sync failed')
    } finally {
      setSyncing(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-orbitron text-lg tracking-wide text-cyan-200">Campaigns</h2>
          <p className="text-xs text-slate-400 mt-1">Related alerts on one source, Wazuh agent status, and external indicators.</p>
        </div>
        <div className="flex gap-2">
          <button onClick={syncTaxii} disabled={syncing} className="px-3 py-2 text-xs uppercase tracking-wider border border-cyan-500/40 text-cyan-300 rounded hover:bg-cyan-500/10 disabled:opacity-50">
            {syncing ? 'Syncing' : 'Sync TAXII'}
          </button>
          <button onClick={load} className="px-3 py-2 text-xs uppercase tracking-wider border border-slate-600 text-slate-300 rounded hover:border-cyan-500/40">
            <RefreshCw className={`w-3.5 h-3.5 inline mr-1 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && <div className="border border-rose-500/30 bg-rose-500/10 text-rose-300 rounded p-3 text-sm">{error}</div>}
      {notice && <div className="border border-cyan-500/30 bg-cyan-500/10 text-cyan-200 rounded p-3 text-sm">{notice}</div>}

      <section className="glass-panel rounded-lg p-4">
        <div className="flex items-center gap-2 text-xs uppercase tracking-widest text-cyan-300 mb-3">
          <Crosshair className="w-4 h-4" /> Correlated activity
        </div>
        {campaigns.length === 0 ? (
          <p className="text-sm text-slate-500">No campaign in the current window. Three or more related alerts from one source are required.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="text-left py-2">Source</th>
                  <th className="text-left">Events</th>
                  <th className="text-left">Techniques</th>
                  <th className="text-left">Sites</th>
                  <th className="text-left">Actor</th>
                  <th className="text-right">Confidence</th>
                </tr>
              </thead>
              <tbody>
                {campaigns.map((row) => (
                  <tr key={`${row.src_ip}-${row.window_start}`} className="border-t border-cyan-500/10">
                    <td className="py-2 font-mono text-cyan-200">{row.src_ip}</td>
                    <td>{row.event_count}</td>
                    <td className="text-slate-300">{(row.techniques || []).join(', ') || '—'}</td>
                    <td className="text-slate-400">{(row.sites || []).join(', ') || '—'}</td>
                    <td className="text-slate-300">{row.known_campaign || row.attacker_type || row.threat_level || '—'}</td>
                    <td className="text-right text-amber-300">{Math.round((row.confidence || 0) * 100)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="glass-panel rounded-lg p-4">
        <div className="flex items-center gap-2 text-xs uppercase tracking-widest text-cyan-300 mb-3">
          <Shield className="w-4 h-4" /> Indicator hits
        </div>
        {hits.length === 0 ? (
          <p className="text-sm text-slate-500">No live alert matches a stored indicator. Sync TAXII, then wait for a source or destination to overlap.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="text-left py-2">Indicator</th>
                  <th className="text-left">Seen as</th>
                  <th className="text-left">Severity</th>
                  <th className="text-left">Site</th>
                  <th className="text-left">When</th>
                </tr>
              </thead>
              <tbody>
                {hits.map((row) => (
                  <tr key={`${row.value}-${row.field}-${row.ml_detected_at}`} className="border-t border-cyan-500/10">
                    <td className="py-2">
                      <div className="font-mono text-cyan-200">{row.value}</div>
                      <div className="text-[11px] text-slate-500">{row.indicator_name || row.source || 'TAXII'}</div>
                    </td>
                    <td className="text-slate-300">{row.field}</td>
                    <td className="uppercase text-amber-300 text-xs">{row.ml_severity || '—'}</td>
                    <td className="text-slate-400">{row.site_id || '—'}</td>
                    <td className="text-slate-400">{row.ml_detected_at ? new Date(row.ml_detected_at).toLocaleString() : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="glass-panel rounded-lg p-4">
        <div className="flex items-center gap-2 text-xs uppercase tracking-widest text-cyan-300 mb-3">
          <Radio className="w-4 h-4" /> Wazuh agents
        </div>
        {agents.length === 0 ? (
          <p className="text-sm text-slate-500">No agent status yet. The connector publishes this once it can reach the Wazuh API.</p>
        ) : (
          <div className="grid sm:grid-cols-2 xl:grid-cols-3 gap-2">
            {agents.map((agent) => (
              <div key={agent.agent_id || agent.agent_name} className="border border-cyan-500/15 rounded px-3 py-2">
                <div className="flex justify-between gap-2">
                  <span className="text-sm text-slate-100">{agent.agent_name || agent.agent_id}</span>
                  <span className={agent.status === 'active' ? 'text-emerald-400 text-xs uppercase' : 'text-amber-300 text-xs uppercase'}>{agent.status || 'unknown'}</span>
                </div>
                <div className="text-[11px] text-slate-500 mt-1 font-mono">{agent.agent_ip || 'no ip'} {agent.site_id ? `· ${agent.site_id}` : ''}</div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="glass-panel rounded-lg p-4">
        <div className="flex items-center gap-2 text-xs uppercase tracking-widest text-cyan-300 mb-3">
          <Shield className="w-4 h-4" /> External indicators
        </div>
        {indicators.length === 0 ? (
          <p className="text-sm text-slate-500">None stored. Configure TAXII_SERVER_URL and TAXII_COLLECTION_ID, then sync.</p>
        ) : (
          <ul className="space-y-2">
            {indicators.slice(0, 40).map((item) => (
              <li key={item.stix_id} className="text-sm border-t border-cyan-500/10 pt-2">
                <span className="font-mono text-cyan-200">{item.value || item.name || item.stix_id}</span>
                <span className="text-slate-500 ml-2">{item.indicator_type}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}
