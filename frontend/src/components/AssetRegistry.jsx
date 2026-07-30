import React, { useEffect, useMemo, useState } from 'react'
import { Database, RefreshCw, Search, ShieldAlert } from 'lucide-react'
import { getToken } from '../auth'

export default function AssetRegistry({ onUnauth }) {
  const [assets, setAssets] = useState([])
  const [sites, setSites] = useState([])
  const [criticality, setCriticality] = useState('')
  const [site, setSite] = useState('')
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(false)

  const token = getToken()

  const loadAssets = async () => {
    if (!token) return onUnauth?.()
    setLoading(true)
    try {
      const qs = new URLSearchParams()
      if (criticality) qs.set('criticality', criticality)
      if (site) qs.set('site', site)
      if (search) qs.set('search', search)
      const res = await fetch(`/api/alerts/assets/?${qs.toString()}`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (res.status === 401) return onUnauth?.()
      setAssets(await res.json())
    } finally {
      setLoading(false)
    }
  }

  const syncAssets = async () => {
    if (!token) return
    setLoading(true)
    try {
      await fetch('/api/alerts/assets/sync/', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      await loadAssets()
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (!token) return
    fetch('/api/reports/sites/', { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : [])
      .then(setSites)
      .catch(() => setSites([]))
  }, [])

  useEffect(() => {
    loadAssets()
  }, [criticality, site])

  const summary = useMemo(() => ({
    total: assets.length,
    critical: assets.filter(a => a.criticality === 'critical').length,
    vulnerable: assets.filter(a => (a.known_vulnerabilities || []).length > 0).length,
  }), [assets])

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <Database className="w-6 h-6 text-cyan-400" />
          <div>
            <h1 className="text-xl font-bold uppercase tracking-widest">Asset Registry</h1>
            <p className="text-xs text-slate-500">Wazuh-backed inventory with site and criticality context.</p>
          </div>
        </div>
        <button onClick={syncAssets} disabled={loading} className="w-full sm:w-auto justify-center bg-cyan-500 text-slate-950 px-4 py-2 rounded text-xs font-bold uppercase flex items-center gap-2 disabled:opacity-50">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} /> Sync Wazuh
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Stat label="Assets" value={summary.total} />
        <Stat label="Critical" value={summary.critical} tone="rose" />
        <Stat label="With Vulns" value={summary.vulnerable} tone="amber" />
      </div>

      <div className="glass-panel rounded-xl border border-slate-800 p-4">
        <div className="flex flex-wrap gap-3 mb-4">
          <div className="w-full sm:w-auto flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded px-3 py-2">
            <Search className="w-4 h-4 text-slate-500" />
            <input value={search} onChange={e => setSearch(e.target.value)} onKeyDown={e => e.key === 'Enter' && loadAssets()} placeholder="Search hostname" className="w-full bg-transparent outline-none text-sm" />
          </div>
          <select value={criticality} onChange={e => setCriticality(e.target.value)} className="flex-1 sm:flex-none bg-slate-900 border border-slate-800 rounded px-3 py-2 text-sm">
            <option value="">All criticalities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select value={site} onChange={e => setSite(e.target.value)} className="flex-1 sm:flex-none bg-slate-900 border border-slate-800 rounded px-3 py-2 text-sm">
            <option value="">All sites</option>
            {sites.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </div>
        <div className="overflow-auto">
          <table className="w-full text-sm">
            <thead className="text-xs uppercase text-slate-500 border-b border-slate-800">
              <tr>
                <th className="text-left py-3">Hostname</th>
                <th className="text-left py-3">IP</th>
                <th className="text-left py-3">OS</th>
                <th className="text-left py-3">Criticality</th>
                <th className="text-left py-3">Site</th>
                <th className="text-left py-3">Vulns</th>
              </tr>
            </thead>
            <tbody>
              {assets.map(asset => (
                <tr key={asset.id} className="border-b border-slate-800/70">
                  <td className="py-3 font-mono text-slate-200">{asset.hostname}</td>
                  <td className="py-3 font-mono text-slate-400">{asset.ip_address || '-'}</td>
                  <td className="py-3 text-slate-400">{[asset.os_platform, asset.os_version].filter(Boolean).join(' ') || '-'}</td>
                  <td className="py-3"><Badge value={asset.criticality} /></td>
                  <td className="py-3 text-slate-400">{asset.site_name || '-'}</td>
                  <td className="py-3 text-slate-400">{(asset.known_vulnerabilities || []).length}</td>
                </tr>
              ))}
              {!assets.length && (
                <tr><td colSpan="6" className="py-12 text-center text-slate-500">No assets found.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

function Stat({ label, value, tone = 'cyan' }) {
  const color = tone === 'rose' ? 'text-rose-400' : tone === 'amber' ? 'text-amber-400' : 'text-cyan-400'
  return <div className="glass-panel rounded-xl border border-slate-800 p-4"><div className="text-xs uppercase text-slate-500">{label}</div><div className={`text-2xl font-bold ${color}`}>{value}</div></div>
}

function Badge({ value }) {
  const tone = value === 'critical' ? 'text-rose-400 border-rose-500/30 bg-rose-500/10' : value === 'high' ? 'text-amber-400 border-amber-500/30 bg-amber-500/10' : 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10'
  return <span className={`px-2 py-1 rounded border text-xs uppercase font-bold ${tone}`}>{value}</span>
}
