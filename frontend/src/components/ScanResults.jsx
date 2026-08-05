import { useState } from 'react'
import ScoreGauge from './ScoreGauge'
import FixModal from './FixModal'
import { SEVERITY_ORDER, sevMeta } from '../lib/format'

// Full result view: summary, servers/tools, and the vulnerability table.
export default function ScanResults({ report }) {
  const [active, setActive] = useState(null) // finding shown in the Fix modal

  const bySev = report.summary?.by_severity || {}
  const findingCount = report.summary?.findings ?? report.findings.length
  const servers = serverList(report)

  return (
    <div className="scan-results">
      {/* summary */}
      <div className="result-summary">
        <ScoreGauge score={report.risk_score} grade={report.grade} />
        <div className="summary-meta">
          <div className="summary-target">{report.target}</div>
          <div className="summary-mode">
            {report.mode === 'live' ? 'Live endpoint scan' : 'Static source scan'}
          </div>
          <div className="summary-counts">
            <span className="count-chip">{servers.length} server(s)</span>
            <span className="count-chip">{report.summary?.tools ?? report.tools.length} tool(s)</span>
            <span className="count-chip">{findingCount} finding(s)</span>
          </div>
          <div className="sev-breakdown">
            {SEVERITY_ORDER.filter((s) => bySev[s]).map((s) => {
              const meta = sevMeta(s)
              return (
                <span key={s} className="sev-pill" style={{ borderColor: meta.color, color: meta.color }}>
                  <b>{bySev[s]}</b> {meta.label}
                </span>
              )
            })}
          </div>
        </div>
      </div>

      {/* servers & tools */}
      <div className="servers-panel">
        <div className="panel-title">MCP servers &amp; tools</div>
        {servers.map((srv) => (
          <div key={srv.name} className="server-block">
            <div className="server-name">📦 {srv.name}</div>
            <div className="tool-chips">
              {srv.tools.length ? srv.tools.map((t) => (
                <span key={t} className="tool-chip">{t}</span>
              )) : <span className="tool-empty">no tools</span>}
            </div>
          </div>
        ))}
      </div>

      {/* vulnerability table */}
      {findingCount === 0 ? (
        <div className="clean-banner">
          ✓ No findings. {report.mode === 'live'
            ? 'Surface scan — handler source is not visible over the wire.'
            : 'Every rule passed.'}
        </div>
      ) : (
        <div className="vuln-panel">
          <div className="panel-title">Vulnerabilities found</div>
          <table className="vuln-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Rule</th>
                <th>Vulnerability</th>
                <th>OWASP</th>
                <th>Server · Tool</th>
                <th>Location</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {report.findings.map((f, i) => {
                const sev = sevMeta(f.severity)
                const loc = f.file ? `${f.file.split(/[\\/]/).pop()}:${f.line}` : '—'
                const srv = f.file ? f.file.split(/[\\/]/).pop() : report.target
                return (
                  <tr key={`${f.rule}-${i}`}>
                    <td><span className="sev-dot" style={{ background: sev.color }} />{sev.label}</td>
                    <td className="mono">{f.rule}</td>
                    <td>{f.mcp_scan || f.title}</td>
                    <td className="mono">{f.owasp}</td>
                    <td>{f.tool || '—'}</td>
                    <td className="mono dim">{loc}</td>
                    <td>
                      <button className="fix-btn" onClick={() => setActive(f)}>Fix</button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      <FixModal finding={active} onClose={() => setActive(null)} />
    </div>
  )
}

// Group tools by their source file (a "server"); live scans have one target.
function serverList(report) {
  if (report.mode === 'live') {
    return [{ name: report.target, tools: report.tools.map((t) => t.name) }]
  }
  const map = new Map()
  for (const t of report.tools) {
    const name = t.file ? t.file.split(/[\\/]/).pop() : 'server'
    if (!map.has(name)) map.set(name, [])
    map.get(name).push(t.name)
  }
  return [...map.entries()].map(([name, tools]) => ({ name, tools }))
}
