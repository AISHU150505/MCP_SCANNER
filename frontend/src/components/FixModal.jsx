import { sevMeta } from '../lib/format'

// Modal showing the full detail + fix for a single finding.
export default function FixModal({ finding, onClose }) {
  if (!finding) return null
  const sev = sevMeta(finding.severity)
  const location = finding.file
    ? `${finding.file.split(/[\\/]/).pop()}:${finding.line}`
    : finding.tool

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <span className="sev-badge" style={{ background: sev.color }}>{sev.label}</span>
          <span className="modal-rule">{finding.rule}</span>
          <button className="modal-close" onClick={onClose}>✕</button>
        </div>

        <h3 className="modal-title">{finding.mcp_scan || finding.title}</h3>

        <div className="modal-meta">
          <span className="tag">{finding.owasp}{finding.owasp_name ? ` · ${finding.owasp_name}` : ''}</span>
          <span className="tag">{finding.cwe}</span>
          {finding.tool && <span className="tag">tool: <b>{finding.tool}</b></span>}
          {location && <span className="tag">at: <b>{location}</b></span>}
        </div>

        {finding.evidence && (
          <div className="modal-section">
            <div className="modal-label">Evidence</div>
            <code className="modal-code">{finding.evidence}</code>
          </div>
        )}

        <div className="modal-section">
          <div className="modal-label">How to fix</div>
          <p className="modal-fix">{finding.remediation}</p>
        </div>
      </div>
    </div>
  )
}
