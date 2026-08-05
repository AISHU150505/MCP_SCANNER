import { useState } from 'react'
import ScanResults from '../components/ScanResults'
import { loadHistory, deleteScan, clearHistory } from '../lib/history'
import { scoreColor } from '../lib/format'

// Past scans, stored in the browser. Click one to see its full report.
export default function Results({ setView }) {
  const [history, setHistory] = useState(loadHistory)
  const [openId, setOpenId] = useState(null)
  const [filter, setFilter] = useState('all') // 'all' | 'static' | 'live'

  const selected = history.find((e) => e.id === openId)
  const filtered = history.filter((e) => {
    if (filter === 'all') return true
    if (filter === 'live') return e.mode === 'live'
    return e.mode !== 'live' // backend returns 'source' for static scans
  })

  function remove(id, e) {
    e.stopPropagation()
    setHistory(deleteScan(id))
    if (openId === id) setOpenId(null)
  }

  function clearAll() {
    setHistory(clearHistory())
    setOpenId(null)
  }

  if (selected) {
    return (
      <div className="view">
        <button className="back-link" onClick={() => setOpenId(null)}>← All results</button>
        <h2 className="view-title">{selected.target}</h2>
        <p className="view-sub">{fmt(selected.at)} · {selected.mode === 'live' ? 'Live scan' : 'Static scan'}</p>
        <ScanResults report={selected.report} />
      </div>
    )
  }

  return (
    <div className="view">
      <div className="results-head">
        <div className="results-title-row">
          <div>
            <h2 className="view-title">Results</h2>
            <p className="view-sub">Every scan you run is saved here in your browser.</p>
          </div>
          {history.length > 0 && (
            <button className="ghost-btn" onClick={clearAll}>Clear all</button>
          )}
        </div>
        {history.length > 0 && (
          <div className="filter-pills">
            {[
              { key: 'all',    label: 'All',    icon: '🗂️' },
              { key: 'static', label: 'Static', icon: '📦' },
              { key: 'live',   label: 'Live',   icon: '🌐' },
            ].map(({ key, label, icon }) => (
              <button
                key={key}
                className={`filter-pill ${filter === key ? 'active' : ''}`}
                onClick={() => setFilter(key)}
              >
                <span>{icon}</span>
                {label}
                <span className="filter-pill-count">
                  {key === 'all' ? history.length : key === 'live' ? history.filter(e => e.mode === 'live').length : history.filter(e => e.mode !== 'live').length}
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      {history.length === 0 ? (
        <div className="empty-state">
          <div className="empty-emoji">🗂️</div>
          <p>No scans yet. Run one and it will show up here.</p>
          <button className="scan-btn narrow" onClick={() => setView('scan')}>Run a scan →</button>
        </div>
      ) : (
        <div className="history-list">
          {filtered.length === 0 && (
            <div className="empty-state" style={{ padding: '40px 20px' }}>
              <div className="empty-emoji">🔍</div>
              <p>No {filter} scans yet.</p>
            </div>
          )}
          {filtered.map((e) => (
            <button key={e.id} className="history-row" onClick={() => setOpenId(e.id)}>
              <span className="hist-score" style={{ color: scoreColor(e.risk_score) }}>{e.risk_score}</span>
              <span className="hist-main">
                <span className="hist-target">{e.target}</span>
                <span className="hist-meta">{fmt(e.at)} · {e.mode === 'live' ? 'Live' : 'Static'}</span>
              </span>
              <span className={`hist-count ${e.findings ? 'has' : 'clean'}`}>
                {e.findings ? `${e.findings} finding${e.findings > 1 ? 's' : ''}` : 'clean'}
              </span>
              <span className="hist-del" onClick={(ev) => remove(e.id, ev)} title="Delete">✕</span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function fmt(iso) {
  const d = new Date(iso)
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}
