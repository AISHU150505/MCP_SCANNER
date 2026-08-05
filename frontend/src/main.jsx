import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './styles.css'
import App from './App.jsx'

// Apply the saved/system theme before first paint to avoid a flash.
const saved = localStorage.getItem('theme')
document.documentElement.dataset.theme =
  saved || (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
