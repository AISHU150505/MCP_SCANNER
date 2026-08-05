import { scoreColor } from '../lib/format'

// A circular gauge showing the 0-100 risk score.
export default function ScoreGauge({ score, grade }) {
  const color = scoreColor(score)
  const radius = 54
  const circ = 2 * Math.PI * radius
  const offset = circ * (1 - score / 100)

  return (
    <div className="gauge">
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r={radius} className="gauge-track" />
        <circle
          cx="70"
          cy="70"
          r={radius}
          className="gauge-fill"
          stroke={color}
          strokeDasharray={circ}
          strokeDashoffset={offset}
          transform="rotate(-90 70 70)"
        />
        <text x="70" y="64" className="gauge-score" fill={color}>
          {score}
        </text>
        <text x="70" y="88" className="gauge-max">
          / 100
        </text>
      </svg>
      <div className="gauge-grade" style={{ color }}>
        {grade}
      </div>
    </div>
  )
}
