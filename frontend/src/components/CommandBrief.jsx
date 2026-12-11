import React, { useEffect, useMemo, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import { Brain, Download, RefreshCw, Shield, Target, TrendingUp } from 'lucide-react'
import { getToken } from '../auth'
import { fetchJson, ML_API } from '../hooks/useSOC'
import jsPDF from 'jspdf'
import html2canvas from 'html2canvas'

function parseForecast(analysis) {
  const text = analysis || ''
  const vol24 = text.match(/next 24h:\s*~?(\d+)/i)
  const vol72 = text.match(/next 72h:\s*~?(\d+)/i)
  const trend = text.match(/trend:\s*([^\n]+)/i)
  const avg = text.match(/avg\s+([\d.]+)\s+alerts\/day/i)
  return {
    vol24: vol24 ? Number(vol24[1]) : null,
    vol72: vol72 ? Number(vol72[1]) : null,
    trend: trend ? trend[1].trim() : 'awaiting sample',
    avg: avg ? Number(avg[1]) : null,
  }
}

export default function CommandBrief({ onUnauth }) {
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [generating, setGenerating] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [error, setError] = useState('')

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      const data = await fetchJson(`${ML_API}/alerts/predictive-analysis/`, onUnauth)
      setReports(data.reports || [])
    } catch (err) {
      setError(err.message || 'Failed to load command brief')
    } finally {
      setLoading(false)
    }
  }

  const generate = async () => {
    setGenerating(true)
    setError('')
    try {
      const token = getToken()
      const r = await fetch(`${ML_API}/alerts/predictive-analysis/`, {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
      const data = await r.json()
      if (!r.ok) throw new Error(data.error || 'Failed to generate brief')
      setReports(prev => [data, ...prev])
    } catch (err) {
      setError(err.message || 'Failed to generate brief')
    } finally {
      setGenerating(false)
    }
  }

  useEffect(() => { load() }, [])

  const latest = reports[0]
  const forecast = useMemo(() => parseForecast(latest?.analysis), [latest])
  const risk = forecast.trend?.toLowerCase().includes('increasing') ? 'ELEVATED' : 'GUARDED'

  const downloadPdf = async () => {
    const element = document.getElementById('command-brief-content')
    if (!element) return
    setDownloading(true)
    try {
      const canvas = await html2canvas(element, { scale: 2, backgroundColor: '#050810' })
      const img = canvas.toDataURL('image/png')
      const pdf = new jsPDF('p', 'mm', 'a4')
      const imgWidth = 210
      const imgHeight = (canvas.height * imgWidth) / canvas.width
      pdf.addImage(img, 'PNG', 0, 0, imgWidth, imgHeight)
      pdf.save('NGAO_Command_Brief.pdf')
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h2 className="text-lg font-orbitron text-cyan-300 uppercase tracking-widest flex items-center gap-2">
            <Shield className="w-5 h-5" /> Command Brief
          </h2>
          <p className="text-[11px] text-slate-500 uppercase tracking-widest mt-1">Senior officer forecast · next 24–72 hours</p>
        </div>
        <div className="flex gap-2">
          <button onClick={downloadPdf} disabled={!latest || downloading} className="px-3 py-2 rounded-md border border-cyan-500/30 text-cyan-300 text-[11px] font-bold uppercase tracking-wider disabled:opacity-40 flex items-center gap-2">
            <Download className="w-3.5 h-3.5" /> {downloading ? 'Exporting' : 'PDF'}
          </button>
          <button onClick={generate} disabled={generating} className="px-3 py-2 rounded-md bg-cyan-400 text-slate-950 text-[11px] font-bold uppercase tracking-wider disabled:opacity-50 flex items-center gap-2">
            {generating ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Brain className="w-3.5 h-3.5" />}
            {generating ? 'Briefing' : 'Generate Brief'}
          </button>
        </div>
      </div>

      {error && <div className="border border-rose-500/30 bg-rose-500/10 text-rose-300 rounded-md p-3 text-xs">{error}</div>}

      <div id="command-brief-content" className="space-y-5">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Metric label="Posture" value={risk} hint="Derived from 7-day volume trend" />
          <Metric label="Next 24h" value={forecast.vol24 ?? '—'} hint="Predicted alert volume" />
          <Metric label="Next 72h" value={forecast.vol72 ?? '—'} hint="Predicted alert volume" />
          <Metric label="Daily baseline" value={forecast.avg ?? '—'} hint={forecast.trend} />
        </div>

        <section className="glass-panel rounded-xl p-5">
          <div className="flex items-center gap-2 text-cyan-300 mb-3">
            <Target className="w-4 h-4" />
            <h3 className="text-xs font-bold uppercase tracking-widest">Recommended focus</h3>
          </div>
          <ul className="text-sm text-slate-300 space-y-2 font-mono">
            <li>1. Confirm Wazuh agents on every deployed unit are heartbeating.</li>
            <li>2. Prioritize rising techniques named in the quantitative forecast.</li>
            <li>3. Clear critical and high alerts before the next command cycle.</li>
            <li>4. If posture is ELEVATED, restrict remote access and review outbound transfers.</li>
          </ul>
        </section>

        <section className="glass-panel rounded-xl p-5">
          <div className="flex items-center gap-2 text-cyan-300 mb-3">
            <TrendingUp className="w-4 h-4" />
            <h3 className="text-xs font-bold uppercase tracking-widest">Forecast narrative</h3>
          </div>
          {loading ? (
            <div className="text-slate-500 text-xs uppercase tracking-widest py-10 text-center">Loading brief...</div>
          ) : latest ? (
            <div className="prose prose-invert prose-sm max-w-none text-slate-300">
              <div className="text-[10px] text-slate-500 mb-3 font-mono">
                {new Date(latest.created_at).toLocaleString()} · {latest.alerts_analyzed} alerts
              </div>
              <ReactMarkdown>{latest.analysis}</ReactMarkdown>
            </div>
          ) : (
            <div className="text-slate-500 text-sm">No brief yet. Generate one from the last 30 days of Wazuh alerts.</div>
          )}
        </section>
      </div>
    </div>
  )
}

function Metric({ label, value, hint }) {
  return (
    <div className="glass-panel rounded-xl p-4">
      <div className="text-[10px] uppercase tracking-widest text-slate-500 font-bold">{label}</div>
      <div className="text-3xl font-orbitron text-cyan-300 mt-2">{value}</div>
      <div className="text-[11px] text-slate-500 mt-2">{hint}</div>
    </div>
  )
}
