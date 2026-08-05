import { useState } from 'react'
import { RULES } from '../lib/catalog'
import { sevMeta } from '../lib/format'

// Lists every rule. Click a row to expand a clean description plus a code example.
export default function Vulnerabilities() {
  const [openId, setOpenId] = useState(null)

  const groups = [
    { key: 'static', label: 'Static rules · source scan', rules: RULES.filter((r) => r.mode === 'static') },
    { key: 'live', label: 'Live rules · endpoint surface', rules: RULES.filter((r) => r.mode === 'live') },
  ]

  return (
    <div className="view">
      <h2 className="view-title">Detection rules</h2>
      <p className="view-sub">{RULES.length} checks across static and live scanning. Click a rule for detail and an example.</p>

      {groups.map((g) => (
        <div key={g.key} className="rule-group">
          <div className="rule-group-head">{g.label} · {g.rules.length}</div>
          <div className="rule-list">
            {g.rules.map((r) => {
              const sev = sevMeta(r.severity)
              const isOpen = openId === r.id
              return (
                <div key={r.id} className={`rule-acc ${isOpen ? 'open' : ''}`} style={{ borderLeftColor: sev.color }}>
                  <button className="rule-acc-head" onClick={() => setOpenId(isOpen ? null : r.id)}>
                    <span className="rule-id">{r.id}</span>
                    <span className="rule-title">{r.title}</span>
                    <span className="sev-badge" style={{ background: sev.color }}>{sev.label}</span>
                    <span className={`rule-caret ${isOpen ? 'open' : ''}`}>▸</span>
                  </button>

                  {isOpen && (
                    <div className="rule-acc-body">
                      <p className="rule-detail">{r.detail}</p>
                      <div className="rule-tags-row">
                        <span className="mini-tag">{r.owasp}</span>
                        <span className="mini-tag">{r.cwe}</span>
                        <span className="mini-tag">{r.mode} scan</span>
                      </div>

                      <div className="rule-note how">
                        <div className="rule-note-label">⚙️ How it happens</div>
                        <p>{r.how}</p>
                      </div>
                      <div className="rule-note attack">
                        <div className="rule-note-label">🎯 How an attacker exploits it</div>
                        <p>{r.attack}</p>
                      </div>

                      <div className="example-grid">
                        <div className="example-col">
                          <div className="example-label bad">✗ Vulnerable</div>
                          <pre className="example-code bad">{r.bad}</pre>
                        </div>
                        <div className="example-col">
                          <div className="example-label good">✓ Fixed</div>
                          <pre className="example-code good">{r.good}</pre>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      ))}
    </div>
  )
}
