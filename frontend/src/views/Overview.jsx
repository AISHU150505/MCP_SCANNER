import { useState } from 'react'
import Reveal from '../components/Reveal'

// Intro box, then one diagram box with three collapsible stages. Click a stage
// title to reveal its detailed flow: how it works, where it breaks, how we fix it.
export default function Overview({ setView }) {
  const [open, setOpen] = useState({ s1: true, s2: false, s3: false })
  const toggle = (k) => setOpen((o) => ({ ...o, [k]: !o[k] }))

  return (
    <div className="view">
      <Reveal>
        <h2 className="view-title">What is an MCP server — and why scan it?</h2>
      </Reveal>

      <Reveal delay={60}>
        <div className="explain-box">
          <p>
            <b>MCP (Model Context Protocol)</b> lets an AI agent call <b>tools</b>{' '}
            exposed by a server — read a file, run a query, hit an API. That power
            is also the risk: every tool is an entry point. <b>mcpscan</b> finds the
            weak ones before an agent ever runs.
          </p>
        </div>
      </Reveal>

      <Reveal delay={110}>
        <section className="panel diagram-box">
          <div className="box-hint">Click a step to expand its flow</div>

          <Stage num="1" label="How it works" open={open.s1} onToggle={() => toggle('s1')}>
            <div className="flow-row">
              <FlowNode icon="👤" title="User" sub="asks a question" />
              <Arrow />
              <FlowNode icon="🤖" title="AI Agent" sub="chooses a tool, fills parameters" />
              <Arrow />
              <FlowNode icon="🔌" title="MCP Server" sub="receives the tool call" accent />
              <Arrow />
              <FlowNode icon="🛠️" title="Tool handler" sub="shell · SQL · HTTP · files" />
              <Arrow />
              <FlowNode icon="💬" title="Answer" sub="result back to the user" />
            </div>
          </Stage>

          <Stage num="2" numClass="danger" label="Where it breaks" open={open.s2} onToggle={() => toggle('s2')}>
            <div className="flow-row wrap">
              <FlowNode icon="💬" title="Prompt injection" risk />
              <FlowNode icon="⌨️" title="Command injection" risk />
              <FlowNode icon="🗄️" title="SQL injection" risk />
              <FlowNode icon="🔑" title="Secret leak" risk />
              <FlowNode icon="🌐" title="SSRF" risk />
              <FlowNode icon="📤" title="Error leak" risk />
            </div>
          </Stage>

          <Stage num="3" numClass="ok" label="How mcpscan fixes it" open={open.s3} onToggle={() => toggle('s3')}>
            <div className="flow-row">
              <FlowNode icon="📥" title="Scan the server" sub="give it a source folder or a live URL" />
              <Arrow />
              <FlowNode icon="🔍" title="Find the weakness" sub="follow agent input to a dangerous call" accent />
              <Arrow />
              <FlowNode icon="🧭" title="Rank & explain" sub="OWASP category, CWE and severity" />
              <Arrow />
              <FlowNode icon="✅" title="Show the fix" sub="a concrete change you can apply" ok />
            </div>
          </Stage>
        </section>
      </Reveal>

      {/* run options */}
      <Reveal delay={160}>
        <div className="card-grid">
          <div className="info-card">
            <div className="info-emoji">📦</div>
            <h3>Static scan</h3>
            <p>You have the code. Point mcpscan at the server folder and it reads the source for you.</p>
            <button className="link-btn" onClick={() => setView('scan')}>Run a static scan →</button>
          </div>
          <div className="info-card">
            <div className="info-emoji">🌐</div>
            <h3>Live scan</h3>
            <p>You only have a URL. mcpscan connects to the running server and checks the tools it offers.</p>
            <button className="link-btn" onClick={() => setView('scan')}>Run a live scan →</button>
          </div>
          <div className="info-card">
            <div className="info-emoji">🧭</div>
            <h3>OWASP-mapped</h3>
            <p>Every issue is tagged with a known industry category, so you know what kind of risk it is.</p>
            <button className="link-btn" onClick={() => setView('owasp')}>See coverage →</button>
          </div>
        </div>
      </Reveal>
    </div>
  )
}

function Stage({ num, numClass = '', label, open, onToggle, children }) {
  return (
    <div className={`stage ${open ? 'open' : ''}`}>
      <button className="stage-head" onClick={onToggle}>
        <span className={`step-num ${numClass}`}>{num}</span>
        <span className="stage-title">{label}</span>
        <span className={`stage-caret ${open ? 'open' : ''}`}>▸</span>
      </button>
      {open && <div className="stage-body">{children}</div>}
    </div>
  )
}

function FlowNode({ icon, title, sub, tag, accent, ok, risk }) {
  const cls = accent ? 'accent' : ok ? 'ok' : risk ? 'risk' : ''
  return (
    <div className={`flow-node ${cls}`}>
      <span className="fn-icon">{icon}</span>
      <span className="fn-title">{title}</span>
      {sub && <span className="fn-sub">{sub}</span>}
      {tag && <span className="fn-tag">{tag}</span>}
    </div>
  )
}

function Arrow() {
  return <span className="flow-arrow">→</span>
}
