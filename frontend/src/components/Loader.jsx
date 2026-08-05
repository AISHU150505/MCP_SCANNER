// Full-panel loader shown while a scan runs.
export default function Loader({ label }) {
  return (
    <div className="loader">
      <div className="loader-orbit">
        <span className="loader-core">🛡️</span>
      </div>
      <div className="loader-text">{label}</div>
      <div className="loader-steps">
        <span>reading tools</span>
        <span>tracing input</span>
        <span>matching rules</span>
        <span>scoring risk</span>
      </div>
    </div>
  )
}
