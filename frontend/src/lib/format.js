// Severity metadata: colour + display order, shared across the UI.
export const SEVERITY = {
  critical: { label: 'Critical', color: '#ff4d6d', order: 0 },
  high: { label: 'High', color: '#ff8c42', order: 1 },
  medium: { label: 'Medium', color: '#ffd23f', order: 2 },
  low: { label: 'Low', color: '#2dd4bf', order: 3 },
  info: { label: 'Info', color: '#a99fb8', order: 4 },
}

export function sevMeta(severity) {
  return SEVERITY[severity] || { label: severity, color: '#a99fb8', order: 9 }
}

// Colour for the overall risk score.
export function scoreColor(score) {
  if (score === 0) return '#34d399'
  if (score < 25) return '#2dd4bf'
  if (score < 50) return '#ffd23f'
  if (score < 75) return '#ff8c42'
  return '#ff4d6d'
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
