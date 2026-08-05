// Thin wrapper around the FastAPI backend. All calls go through the Vite
// proxy at /api -> http://127.0.0.1:8000.

async function handle(res) {
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const body = await res.json()
      if (body.detail) detail = body.detail
    } catch {
      /* non-JSON error body */
    }
    throw new Error(detail)
  }
  return res.json()
}

// Static scan: upload a server's files (a directory selection).
export async function scanSource(fileList) {
  const form = new FormData()
  for (const file of fileList) {
    // Preserve the folder structure by sending the relative path as the name.
    const relPath = file.webkitRelativePath || file.name
    form.append('files', file, relPath)
  }
  const res = await fetch('/api/scan/source', { method: 'POST', body: form })
  return handle(res)
}

// Live scan: hand a URL (and optional bearer token) to the backend.
export async function scanLive(url, token) {
  const res = await fetch('/api/scan/live', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, token: token || null }),
  })
  return handle(res)
}
