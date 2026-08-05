import { useState } from 'react'

// Left navigation with two expandable groups: learn about MCP security, and run a scan.
export default function Sidebar({ view, setView }) {
  const [open, setOpen] = useState({ learn: true, scan: true })
  const toggle = (k) => setOpen((o) => ({ ...o, [k]: !o[k] }))

  const item = (id, label, icon) => (
    <button
      className={`nav-item ${view === id ? 'active' : ''}`}
      onClick={() => setView(id)}
    >
      <span className="nav-icon">{icon}</span>
      {label}
    </button>
  )

  const group = (key, heading, children) => (
    <div className="nav-group">
      <button className="nav-group-head" onClick={() => toggle(key)}>
        <span>{heading}</span>
        <span className={`caret ${open[key] ? 'open' : ''}`}>▸</span>
      </button>
      {open[key] && <div className="nav-group-body">{children}</div>}
    </div>
  )

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <span className="brand-mark">🛡️</span>
        <div>
          <h4>MCP security scanner</h4>
        </div>
      </div>

      {group('learn', 'MCP & security', (
        <>
          {item('overview', 'Overview', '📖')}
          {item('vulnerabilities', 'Detection rules', '🐛')}
          {item('owasp', 'OWASP LLM mapping', '🧭')}
        </>
      ))}

      {group('scan', 'Scan', (
        <>
          {item('scan', 'Run a scan', '⚡')}
          {item('results', 'Results', '🗂️')}
        </>
      ))}
    </aside>
  )
}
