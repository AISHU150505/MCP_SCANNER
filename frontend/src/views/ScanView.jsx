import { useEffect, useRef, useState } from 'react'
import Loader from '../components/Loader'
import ScanResults from '../components/ScanResults'
import { scanSource, scanLive } from '../api'
import { saveScan } from '../lib/history'

export default function ScanView({ setView }) {
  const [mode, setMode] = useState('static') // 'static' | 'live'
  const [files, setFiles] = useState([])
  const [folderName, setFolderName] = useState('')
  const [url, setUrl] = useState('')
  const [token, setToken] = useState('')

  const [busy, setBusy] = useState(false)
  const [report, setReport] = useState(null)
  const [error, setError] = useState('')

  const inputRef = useRef(null)
  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.setAttribute('webkitdirectory', '')
      inputRef.current.setAttribute('directory', '')
    }
  }, [mode])

  // Reset results when switching mode.
  function switchMode(m) {
    setMode(m)
    setReport(null)
    setError('')
  }

  function onPickFolder(e) {
    const picked = Array.from(e.target.files || [])
    setFiles(picked)
    setFolderName(picked[0]?.webkitRelativePath?.split('/')[0] || '')
    setReport(null)
    setError('')
  }

  const pyFiles = files.filter((f) => f.name.endsWith('.py'))

  async function run() {
    setBusy(true)
    setError('')
    setReport(null)
    try {
      const result = mode === 'static'
        ? await scanSource(files)
        : await scanLive(url, token)
      setReport(result)
      saveScan(result) // persist to Results history
    } catch (e) {
      setError(e.message || 'Scan failed')
    } finally {
      setBusy(false)
    }
  }

  const canScan = mode === 'static' ? pyFiles.length > 0 : url.trim().length > 0

  return (
    <div className="view">
      <h2 className="view-title">Run a scan</h2>

      {/* mode toggle */}
      <label className="field-label">Scan type</label>
      <div style={{
        display: 'inline-flex',
        gap: '6px',
        background: 'rgba(255,255,255,0.04)',
        border: '1px solid rgba(255,255,255,0.08)',
        borderRadius: '10px',
        padding: '4px',
      }}>
        {[
          { value: 'static', icon: '📦', label: 'Static', sub: '14 rules · source folder' },
          { value: 'live',   icon: '🌐', label: 'Live',   sub: 'surface rules · endpoint' },
        ].map(({ value, icon, label, sub }) => {
          const active = mode === value
          return (
            <button
              key={value}
              onClick={() => switchMode(value)}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '7px 14px',
                borderRadius: '7px',
                border: active ? '1px solid rgba(139,92,246,0.55)' : '1px solid transparent',
                background: active
                  ? 'linear-gradient(135deg,rgba(139,92,246,0.18) 0%,rgba(99,102,241,0.12) 100%)'
                  : 'transparent',
                color: active ? '#c4b5fd' : 'rgba(255,255,255,0.45)',
                cursor: 'pointer',
                transition: 'all 0.18s ease',
                fontSize: '13px',
                fontWeight: active ? 600 : 400,
                whiteSpace: 'nowrap',
                boxShadow: active ? '0 0 0 1px rgba(139,92,246,0.15) inset' : 'none',
              }}
            >
              <span style={{ fontSize: '14px', lineHeight: 1 }}>{icon}</span>
              <span style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: '1px' }}>
                <span>{label}</span>
                <span style={{
                  fontSize: '10px',
                  fontWeight: 400,
                  color: active ? 'rgba(196,181,253,0.6)' : 'rgba(255,255,255,0.25)',
                  letterSpacing: '0.01em',
                }}>{sub}</span>
              </span>
              {active && (
                <span style={{
                  width: '6px', height: '6px',
                  borderRadius: '50%',
                  background: '#a78bfa',
                  boxShadow: '0 0 6px #a78bfa',
                  marginLeft: '2px',
                  flexShrink: 0,
                }} />
              )}
            </button>
          )
        })}
      </div>

      {/* static path */}
      {mode === 'static' && (
        <div className="scan-block">
          <label className="folder-pick">
            <input ref={inputRef} type="file" multiple onChange={onPickFolder} hidden />
            <span className="folder-pick-icon">⬆</span>
            <span className="folder-pick-text">
              {folderName ? (
                <>
                  <b>{folderName}</b>
                  <span className="folder-pick-sub">{files.length} files · {pyFiles.length} Python</span>
                </>
              ) : (
                <>
                  <b>Choose a folder</b>
                  <span className="folder-pick-sub">files listed before scanning</span>
                </>
              )}
            </span>
          </label>

          {files.length > 0 && (
            <div className="file-list">
              <div className="file-list-head">Files in {folderName || 'folder'} ({files.length})</div>
              <div className="file-scroll">
                {files.map((f) => {
                  const rel = f.webkitRelativePath || f.name
                  const py = f.name.endsWith('.py')
                  return (
                    <div key={rel} className={`file-row ${py ? 'py' : ''}`}>
                      <span className="file-ic">{py ? '🐍' : '📄'}</span>
                      <span className="file-path">{rel}</span>
                      {py && <span className="file-badge">will scan</span>}
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* live path */}
      {mode === 'live' && (
        <div className="scan-block">
          <label className="field-label">Endpoint URL</label>
          <input
            className="text-input"
            placeholder="https://mcp.deepwiki.com/mcp  or  http://127.0.0.1:8001/mcp"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <label className="field-label">Token (optional — authenticated servers)</label>
          <input
            className="text-input"
            type="password"
            placeholder="sent as Authorization: Bearer …"
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
        </div>
      )}

      <button className="scan-btn" disabled={!canScan || busy} onClick={run}>
        {busy ? 'Scanning…' : mode === 'static' ? 'Scan all MCP servers' : 'Scan endpoint'}
      </button>

      {error && <div className="error-banner">⚠ {error}</div>}
      {busy && <Loader label="Scanning all MCP servers…" />}
      {report && !busy && (
        <>
          <div className="saved-note">
            ✓ Saved to <button className="inline-link" onClick={() => setView('results')}>Results</button>
          </div>
          <ScanResults report={report} />
        </>
      )}
    </div>
  )
}
