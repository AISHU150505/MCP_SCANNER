import { useEffect, useState } from 'react'
import Sidebar from './components/Sidebar'
import Overview from './views/Overview'
import Vulnerabilities from './views/Vulnerabilities'
import OwaspScans from './views/OwaspScans'
import ScanView from './views/ScanView'
import Results from './views/Results'

function initialTheme() {
  const saved = localStorage.getItem('theme')
  if (saved === 'light' || saved === 'dark') return saved
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

export default function App() {
  const [view, setView] = useState('overview')
  const [theme, setTheme] = useState(initialTheme)

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('theme', theme)
  }, [theme])

  const toggleTheme = () => setTheme((t) => (t === 'light' ? 'dark' : 'light'))

  return (
    <div className="layout">
      <Sidebar view={view} setView={setView} />
      <main className="content">
        <button
          className="theme-fab"
          onClick={toggleTheme}
          title={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
          aria-label="Toggle color theme"
        >
          {theme === 'light' ? '🌙' : '☀️'}
        </button>
        {view === 'overview' && <Overview setView={setView} />}
        {view === 'vulnerabilities' && <Vulnerabilities />}
        {view === 'owasp' && <OwaspScans />}
        {view === 'scan' && <ScanView setView={setView} />}
        {view === 'results' && <Results setView={setView} />}
      </main>
    </div>
  )
}
