import { OWASP } from '../lib/catalog'

// The OWASP LLM Top 10 (2025) coverage map.
export default function OwaspScans() {
  const covered = OWASP.filter((o) => o.covered).length

  return (
    <div className="view">
      <h2 className="view-title">OWASP LLM Top 10 mapping</h2>
      <p className="view-sub">{covered} of 10 OWASP LLM Top 10 (2025) categories covered by the rulepack.</p>

      <div className="owasp-table">
        <div className="owasp-head">
          <span>Category</span>
          <span>Name</span>
          <span>Status</span>
          <span>Rules</span>
        </div>
        {OWASP.map((o) => (
          <div key={o.code} className={`owasp-row ${o.covered ? '' : 'na'}`}>
            <span className="owasp-code">{o.code}</span>
            <span className="owasp-name">{o.name}</span>
            <span>
              <span className={`cover-pill ${o.covered ? 'yes' : 'no'}`}>
                {o.covered ? 'Covered' : 'N/A'}
              </span>
            </span>
            <span className="owasp-rules">{o.rules}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
