// Scan history persisted in the browser (localStorage). Every completed scan is
// stored here so the Results view can show past runs without a database.

const KEY = 'mcpscan.history'
const LIMIT = 50

export function loadHistory() {
  try {
    const raw = localStorage.getItem(KEY)
    return raw ? JSON.parse(raw) : []
  } catch {
    return []
  }
}

// Save a completed report; returns the new history array.
export function saveScan(report) {
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    at: new Date().toISOString(),
    target: report.target,
    mode: report.mode,
    risk_score: report.risk_score,
    grade: report.grade,
    findings: report.summary?.findings ?? report.findings?.length ?? 0,
    report,
  }
  const next = [entry, ...loadHistory()].slice(0, LIMIT)
  try {
    localStorage.setItem(KEY, JSON.stringify(next))
  } catch {
    /* quota exceeded — keep the in-memory list */
  }
  return next
}

export function deleteScan(id) {
  const next = loadHistory().filter((e) => e.id !== id)
  localStorage.setItem(KEY, JSON.stringify(next))
  return next
}

export function clearHistory() {
  localStorage.removeItem(KEY)
  return []
}
