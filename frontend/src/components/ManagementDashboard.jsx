import React, { useEffect, useState } from 'react'
import { BarChart2, Building2, FileText, ShieldCheck } from 'lucide-react'
import { getToken } from '../auth'

export default function ManagementDashboard({ onUnauth }) {
  const [summary, setSummary] = useState(null)
  const [archive, setArchive] = useState([])
  const token = getToken()

  const downloadScheduledReport = async (item) => {
    if (!token) return
    const response = await fetch(`/api/reports/scheduled/${item.id}/download/`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    if (!response.ok) return
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `moran_csoc_${item.report_window}_${item.id}.txt`
    link.click()
    URL.revokeObjectURL(url)
  }

  useEffect(() => {
    if (!token) return onUnauth?.()
    Promise.all([
      fetch('/api/reports/management/summary/', { headers: { Authorization: `Bearer ${token}` } }),
      fetch('/api/reports/scheduled/archive/', { headers: { Authorization: `Bearer ${token}` } }),
    ])
      .then(async ([s, a]) => {
        if (s.status === 401 || a.status === 401) return onUnauth?.()
        setSummary(await s.json())
        setArchive(await a.json())
      })
      .catch(() => {})
  }, [])

  if (!summary) return <div className="text-slate-500">Loading management view...</div>

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3 border-b border-slate-800 pb-4">
        <ShieldCheck className="w-6 h-6 text-cyan-400" />
        <div>
          <h1 className="text-xl font-bold uppercase tracking-widest">Management Dashboard</h1>
          <p className="text-xs text-slate-500">Leadership summary from scheduled reporting, assets, and risk trend.</p>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <Metric label="Health Score" value={`${summary.health_score}/100`} />
        <Metric label="7-Day Incidents" value={summary.recent_incidents} />
        <Metric label="Trend Delta" value={summary.trend_delta > 0 ? `+${summary.trend_delta}` : summary.trend_delta} />
        <Metric label="Critical Assets" value={summary.critical_assets} />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="glass-panel rounded-xl border border-slate-800 p-5">
          <div className="flex items-center gap-2 mb-4 text-cyan-400"><BarChart2 className="w-4 h-4" /><h2 className="text-sm font-bold uppercase">Top Risks</h2></div>
          <div className="space-y-3">
            {summary.top_risks.map((risk, i) => <div key={i} className="bg-slate-900/50 border border-slate-800 rounded p-3 text-sm text-slate-300">{risk}</div>)}
          </div>
        </section>

        <section className="glass-panel rounded-xl border border-slate-800 p-5">
          <div className="flex items-center gap-2 mb-4 text-cyan-400"><Building2 className="w-4 h-4" /><h2 className="text-sm font-bold uppercase">Branch Comparison</h2></div>
          <div className="space-y-2">
            {summary.sites.map(site => (
              <div key={site.id} className="grid grid-cols-1 sm:grid-cols-3 gap-1 sm:gap-3 text-sm border-b border-slate-800 py-2">
                <span className="text-slate-200">{site.name}</span>
                <span className="text-slate-400">{site.asset_count} assets</span>
                <span className="text-amber-400">{site.incident_count} incidents</span>
              </div>
            ))}
            {!summary.sites.length && <div className="text-slate-500 text-sm">No active sites configured.</div>}
          </div>
        </section>
      </div>

      <section className="glass-panel rounded-xl border border-slate-800 p-5">
        <div className="flex items-center gap-2 mb-4 text-cyan-400"><FileText className="w-4 h-4" /><h2 className="text-sm font-bold uppercase">Scheduled Report Archive</h2></div>
        <div className="space-y-3 max-h-[360px] overflow-auto">
          {archive.map(item => (
            <div key={item.id} className="border border-slate-800 rounded p-3 bg-slate-900/40">
              <div className="flex justify-between text-xs uppercase text-slate-500">
                <span>{item.site} - {item.report_window}</span>
                <span>{new Date(item.triggered_at).toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between gap-3 mt-2">
                <div className="text-sm text-slate-300">{item.incident_count} incident(s), {item.recipients_sent} sent, {item.recipients_failed} failed</div>
                <button onClick={() => downloadScheduledReport(item)} className="text-xs text-cyan-400 hover:text-cyan-300 uppercase font-bold">Download</button>
              </div>
              {item.body_preview && <pre className="mt-2 whitespace-pre-wrap text-xs text-slate-500 max-h-28 overflow-hidden">{item.body_preview}</pre>}
            </div>
          ))}
          {!archive.length && <div className="text-slate-500 text-sm">No scheduled reports yet.</div>}
        </div>
      </section>
    </div>
  )
}

function Metric({ label, value }) {
  return <div className="glass-panel rounded-xl border border-slate-800 p-4"><div className="text-xs uppercase text-slate-500">{label}</div><div className="text-2xl font-bold text-cyan-400">{value}</div></div>
}
