'use client'
import { useState } from 'react'
import { repo } from '@/lib/site'

const email = 'karthikkpoojar@gmail.com'
const portfolio = 'https://karthik-portfolioo.netlify.app/'
const linkedin = 'https://www.linkedin.com/in/karthik-9b4211252/'

const Ext = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M7 17 17 7M8 7h9v9" /></svg>
)

/** The reach-out block at the bottom of every page. */
export default function Contact() {
  const [copied, setCopied] = useState<'' | 'ok' | 'fail'>('')
  const copy = async () => {
    try { await navigator.clipboard.writeText(email); setCopied('ok') } catch { setCopied('fail') }
    setTimeout(() => setCopied(''), 2000)
  }
  return (
    <section className="contact" aria-labelledby="contact-h">
      <div className="contact-copy">
        <p className="eyebrow">Reach out</p>
        <h2 id="contact-h">Let&rsquo;s build <em>together</em>.</h2>
        <p>I built Holdfast end to end: the Go control plane, the attack engine, Kubernetes and cloud integrations, CI/CD and this site. If your team ships AI agents, runs platform or security infrastructure, or just wants to compare notes, I&rsquo;d love to <b>connect, collaborate</b> and hear your feedback on Holdfast.</p>
        <p className="contact-note">Always happy to talk platform engineering, DevOps and AI security, swap ideas or build something together. I usually reply within a day.</p>
      </div>
      <div className="contact-act">
        <div className="contact-mail">
          <a href={`mailto:${email}?subject=${encodeURIComponent('Hello from Holdfast')}`}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M3 6h18v12H3zM3 7l9 6 9-6" /></svg>
            <span>{email}</span>
          </a>
          <button type="button" onClick={copy} aria-live="polite">{copied === 'ok' ? 'Copied' : copied === 'fail' ? 'Copy failed' : 'Copy'}</button>
        </div>
        <ul className="contact-links">
          <li><a href={portfolio} target="_blank" rel="noopener">Portfolio <Ext /></a></li>
          <li><a href={linkedin} target="_blank" rel="noopener">LinkedIn <Ext /></a></li>
          <li><a href={`${repo}/blob/main/SECURITY.md`} target="_blank" rel="noopener">Report a security issue <Ext /></a></li>
        </ul>
      </div>
    </section>
  )
}
