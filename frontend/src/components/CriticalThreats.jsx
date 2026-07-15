import React, { useState, useMemo } from 'react'
import { Shield, Download, Eye, X, Loader2, FileText, Settings2 } from 'lucide-react'
import { getAgentName, getSrcIp, getDstIp, getAlertId, getEventType } from '../utils/fieldExtractor'
import { getToken } from '../auth'

export default function CriticalThreats({ alerts, connector, userProfile }) {
  const [selectedAlert, setSelectedAlert] = useState(null)
  const [isGenerating, setIsGenerating] = useState(false)
  const [reportData, setReportData] = useState(null)

  // Filter for critical alerts (e.g. level >= 10 or ml_severity critical/high)
  const criticalAlerts = useMemo(() => {
    return alerts.filter(a => {
      if (a.ml_severity === 'critical' || a.ml_severity === 'high') return true;
      if (connector === 'wazuh') {
        return a.rule?.level >= 10
      }
      return a.severity === 'critical' || a.severity === 'high'
    }).slice(0, 50) // limit to 50 for performance
  }, [alerts, connector])

  const asArray = (value) => {
    if (!value) return []
    return Array.isArray(value) ? value.filter(Boolean) : [value]
  }

  const cleanText = (value) => {
    if (!value || typeof value !== 'string') return ''
    return value.trim()
  }

  const firstText = (...values) => {
    for (const value of values) {
      const text = cleanText(value)
      if (text) return text
    }
    return ''
  }

  const getAffectedIp = (alert) => (
    alert?.asset_ip ||
    alert?.agent_ip ||
    alert?.agent?.ip ||
    alert?.agent?.ip_address ||
    alert?.host?.ip ||
    alert?.host_ip ||
    alert?.computer_ip ||
    getDstIp(alert) ||
    getSrcIp(alert) ||
    'Unknown IP'
  )

  const getIncidentEvent = (alert) => {
    return firstText(
      alert?.event_type?.replaceAll?.('_', ' '),
      alert?.rule?.description,
      alert?.wazuh_description,
      alert?.message,
      alert?.ml_rf_class?.replaceAll?.('_', ' '),
      getEventType(alert)
    ) || 'Security anomaly detected'
  }

  const getIncidentDescriptionFallback = (alert) => {
    return firstText(
      alert?.ml_explanation,
      alert?.ai_explanation,
      alert?.wazuh_description,
      alert?.rule?.description,
      alert?.message,
      alert?.full_log
    ) || 'Security telemetry generated a high-severity alert that requires analyst validation and correlation with host and network logs.'
  }

  const getMitreTactic = (alert) => {
    const values = [
      ...asArray(alert?.mitre_tactic),
      ...asArray(alert?.mitre_tactics),
      ...asArray(alert?.rule?.mitre?.tactic),
      ...asArray(alert?.rule?.mitre?.tactics),
    ]
    return values.length ? [...new Set(values)].join(', ') : 'Unknown'
  }

  const getMitreTechnique = (alert) => {
    const ids = [
      ...asArray(alert?.mitre_id),
      ...asArray(alert?.mitre_ids),
      ...asArray(alert?.mitre_technique),
      ...asArray(alert?.mitre_techniques),
      ...asArray(alert?.rule?.mitre?.id),
      ...asArray(alert?.rule?.mitre?.ids),
    ]
    const names = [
      ...asArray(alert?.rule?.mitre?.technique),
      ...asArray(alert?.rule?.mitre?.techniques),
    ]
    const values = [...ids, ...names]
    return values.length ? [...new Set(values)].join(', ') : 'Unknown'
  }

  const normalizeBullets = (text, fallback) => {
    const source = cleanText(text) || fallback
    return source
      .split('\n')
      .map(line => line.trim())
      .filter(Boolean)
      .map(line => line.replace(/^[-*•]\s*/, '• '))
      .map(line => line.startsWith('• ') ? line : `• ${line}`)
      .join('\n')
  }

  const parseAiSections = (reply) => {
    const parts = (reply || '').split('|||').map(part => part.trim()).filter(Boolean)
    return {
      description: parts[0] || '',
      actions: parts[1] || '',
      recommendations: parts[2] || '',
    }
  }

  const handleView = async (alert) => {
    setSelectedAlert(alert)
    setIsGenerating(true)
    setReportData(null)

    try {
      const token = getToken()
      const prompt = `You are an expert military CSOC analyst. Analyze this alert and provide exactly 3 sections of text separated by "|||". 
1) A detailed incident description explaining the vulnerability or attack.
2) 4-5 bullet points of Actions Taken (past tense, e.g. "Reviewed vulnerability details").
3) 4-5 bullet points of Recommendations (imperative, e.g. "Apply vendor updates").

Do NOT include any markdown headers, just the text. Use "|||" as the exact delimiter.
Alert Data: ${JSON.stringify(alert)}`

      const resp = await fetch('/api/brain/chat/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { 'Authorization': `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ message: prompt, history: [] })
      })

      if (!resp.ok) throw new Error('Failed to generate report')
      const data = await resp.json()
      
      const sections = parseAiSections(data.reply)
      
      setReportData({
        greeting: new Date().getHours() < 12 ? 'morning' : new Date().getHours() < 18 ? 'afternoon' : 'evening',
        socName: 'MORAN CSOC',
        monitoringTool: connector === 'wazuh' ? 'Wazuh' : 'NGAO EDR',
        incidentDesc: sections.description || getIncidentDescriptionFallback(alert),
        actions: normalizeBullets(sections.actions, 'Analyst reviewed the alert and captured affected indicators.\nAlert details were correlated with available SOC telemetry.\nIncident severity was validated against automated classification.\nCase details were retained for follow-up investigation.'),
        recommendations: normalizeBullets(sections.recommendations, 'Validate the affected host and review related activity.\nConfirm whether the observed behavior is authorized.\nApply containment or hardening controls where malicious activity is confirmed.\nPreserve relevant logs and evidence for follow-on analysis.')
      })

    } catch (e) {
      console.error(e)
      setReportData({
        greeting: 'evening',
        socName: 'MORAN CSOC',
        monitoringTool: 'Wazuh',
        incidentDesc: getIncidentDescriptionFallback(alert),
        actions: normalizeBullets('', 'AI generation failed, so the analyst reviewed the alert manually.\nAffected indicators were captured from available telemetry.\nIncident severity was retained for follow-up investigation.'),
        recommendations: normalizeBullets('', 'Check the AI backend connection.\nValidate the affected host and related alerts.\nPreserve logs while the report is reviewed manually.')
      })
    } finally {
      setIsGenerating(false)
    }
  }

  const getDtg = () => {
    const d = new Date()
    const day = String(d.getDate()).padStart(2, '0')
    const hours = String(d.getHours()).padStart(2, '0')
    const mins = String(d.getMinutes()).padStart(2, '0')
    const month = d.toLocaleString('en-US', { month: 'short' }).toUpperCase()
    const year = String(d.getFullYear()).slice(-2)
    return `${day}${hours}${mins}C ${month} ${year}`
  }

  const getDisplayName = () => {
    if (!userProfile) return 'Analyst'
    const nameParts = userProfile.name?.trim().split(' ') || []
    const surname = nameParts.length > 1 ? nameParts[nameParts.length - 1] : nameParts[0] || 'Analyst'
    return `${userProfile.rank || 'SOC'} ${surname}`
  }

  const downloadReport = () => {
    if (!reportData || !selectedAlert) return
    
    const host = `${getAffectedIp(selectedAlert)} (${getAgentName(selectedAlert)})`
    const evt = getIncidentEvent(selectedAlert)
    const tactic = getMitreTactic(selectedAlert)
    const technique = getMitreTechnique(selectedAlert)

    const reportText = `Good ${reportData.greeting} Madam,
${reportData.socName} Report As at: ${getDtg()}
Monitoring Tool: ${reportData.monitoringTool}
Terrain / Affected Host: ${host}

Incident / Event
${reportData.monitoringTool} detected: ${evt}

Incident Description
${reportData.incidentDesc}

Tactic: ${tactic}
Technique: ${technique}

Actions Taken
${reportData.actions}

Recommendations
${reportData.recommendations}

Reporting Analyst: ${getDisplayName()}
`

    const blob = new Blob([reportText], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `CSOC_Report_${getAlertId(selectedAlert)}.txt`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-[#090d16]">
      <div className="p-6 border-b border-slate-800 bg-[#0e1522] shrink-0">
        <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
          <Shield className="w-5 h-5 text-rose-500" />
          Critical Threats & Anomalies
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Review high-severity alerts and generate military-standard CSOC reports.
        </p>
      </div>

      <div className="flex-1 overflow-y-auto p-6">
        <div className="space-y-3">
          {criticalAlerts.length === 0 ? (
            <div className="text-center py-12 text-slate-500">
              <Shield className="w-12 h-12 mx-auto mb-3 opacity-20" />
              <p>No critical threats detected in the current timeframe.</p>
            </div>
          ) : (
            criticalAlerts.map(alert => (
              <div key={getAlertId(alert)} className="bg-[#151c2b] border border-rose-500/20 rounded-lg p-4 flex items-center justify-between hover:border-rose-500/40 transition-colors">
                <div className="flex-1 min-w-0 pr-4">
                  <div className="flex items-center gap-3 mb-1">
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-400">CRITICAL</span>
                    <span className="text-xs text-slate-400 font-mono">{new Date(alert.timestamp).toLocaleString()}</span>
                    <span className="text-xs text-slate-400">Agent: <span className="text-slate-200">{getAgentName(alert)}</span></span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-200 truncate">
                    {alert.rule?.description || alert.message || 'Critical Anomaly Detected'}
                  </h3>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button 
                    onClick={() => handleView(alert)}
                    className="px-3 py-1.5 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 text-xs font-semibold rounded-md transition-colors flex items-center gap-1.5"
                  >
                    <Eye className="w-3.5 h-3.5" /> View
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {selectedAlert && (
        <div className="fixed inset-0 z-[100] bg-black/80 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="bg-[#0e1522] border border-slate-700 rounded-xl shadow-2xl w-full max-w-4xl max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
              <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
                <FileText className="w-5 h-5 text-cyan-400" /> CSOC Report Generator
              </h2>
              <button onClick={() => setSelectedAlert(null)} className="text-slate-400 hover:text-rose-400 transition-colors">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6">
              {isGenerating ? (
                <div className="flex flex-col items-center justify-center py-20 text-cyan-500">
                  <Loader2 className="w-10 h-10 animate-spin mb-4" />
                  <p className="text-sm font-semibold animate-pulse">AI is generating CSOC Report...</p>
                  <p className="text-xs text-slate-500 mt-2">Analyzing vulnerability details and mitigation steps</p>
                </div>
              ) : reportData ? (
                <div className="space-y-6">
                  <div className="bg-[#151c2b] p-4 rounded-lg border border-slate-800 space-y-4">
                    <h3 className="text-xs font-bold text-slate-400 uppercase tracking-widest flex items-center gap-2 mb-3">
                      <Settings2 className="w-4 h-4" /> Report Configuration
                    </h3>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      <div>
                        <label className="block text-[10px] text-slate-500 uppercase tracking-wider mb-1">Greeting Time</label>
                        <select 
                          value={reportData.greeting}
                          onChange={(e) => setReportData({...reportData, greeting: e.target.value})}
                          className="w-full bg-[#090d16] border border-slate-700 rounded p-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                        >
                          <option value="morning">Morning</option>
                          <option value="afternoon">Afternoon</option>
                          <option value="evening">Evening</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[10px] text-slate-500 uppercase tracking-wider mb-1">SOC Name</label>
                        <input 
                          type="text" 
                          value={reportData.socName}
                          onChange={(e) => setReportData({...reportData, socName: e.target.value})}
                          className="w-full bg-[#090d16] border border-slate-700 rounded p-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>
                      <div>
                        <label className="block text-[10px] text-slate-500 uppercase tracking-wider mb-1">Monitoring Tool</label>
                        <input 
                          type="text" 
                          value={reportData.monitoringTool}
                          onChange={(e) => setReportData({...reportData, monitoringTool: e.target.value})}
                          className="w-full bg-[#090d16] border border-slate-700 rounded p-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>
                    </div>
                  </div>

                  <div className="bg-[#090d16] p-5 rounded-lg border border-slate-800 font-mono text-sm space-y-6 text-slate-300">
                    <div>
                      <p>Good {reportData.greeting} Madam,</p>
                      <p className="font-bold text-slate-100">{reportData.socName} Report As at: {getDtg()}</p>
                      <p>Monitoring Tool: {reportData.monitoringTool}</p>
                      <p>Terrain / Affected Host: {getAffectedIp(selectedAlert)} ({getAgentName(selectedAlert)})</p>
                    </div>

                    <div>
                      <h4 className="font-bold text-slate-200 underline mb-1">Incident / Event</h4>
                      <p>{reportData.monitoringTool} detected: {getIncidentEvent(selectedAlert)}</p>
                    </div>

                    <div>
                      <h4 className="font-bold text-slate-200 underline mb-1">Incident Description</h4>
                      <textarea 
                        className="w-full bg-transparent border border-transparent hover:border-slate-700 focus:border-cyan-500 rounded p-1 resize-y outline-none min-h-[100px]"
                        value={reportData.incidentDesc}
                        onChange={(e) => setReportData({...reportData, incidentDesc: e.target.value})}
                      />
                    </div>

                    <div>
                      <p><span className="font-bold text-slate-200">Tactic:</span> {getMitreTactic(selectedAlert)}</p>
                      <p><span className="font-bold text-slate-200">Technique:</span> {getMitreTechnique(selectedAlert)}</p>
                    </div>

                    <div>
                      <h4 className="font-bold text-slate-200 underline mb-1">Actions Taken</h4>
                      <textarea 
                        className="w-full bg-transparent border border-transparent hover:border-slate-700 focus:border-cyan-500 rounded p-1 resize-y outline-none min-h-[100px]"
                        value={reportData.actions}
                        onChange={(e) => setReportData({...reportData, actions: e.target.value})}
                      />
                    </div>

                    <div>
                      <h4 className="font-bold text-slate-200 underline mb-1">Recommendations</h4>
                      <textarea 
                        className="w-full bg-transparent border border-transparent hover:border-slate-700 focus:border-cyan-500 rounded p-1 resize-y outline-none min-h-[120px]"
                        value={reportData.recommendations}
                        onChange={(e) => setReportData({...reportData, recommendations: e.target.value})}
                      />
                    </div>

                    <div>
                      <p className="font-bold text-slate-200">Reporting Analyst: {getDisplayName()}</p>
                    </div>
                  </div>
                </div>
              ) : null}
            </div>

            <div className="px-6 py-4 border-t border-slate-800 flex justify-end gap-3 bg-[#0e1522] rounded-b-xl">
              <button 
                onClick={() => setSelectedAlert(null)}
                className="px-4 py-2 text-sm font-semibold text-slate-400 hover:text-slate-200 transition-colors"
              >
                Close
              </button>
              <button 
                disabled={isGenerating || !reportData}
                onClick={downloadReport}
                className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-900 text-sm font-bold rounded-lg transition-colors flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                <Download className="w-4 h-4" /> Download Report (.txt)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
