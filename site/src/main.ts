import './style.css'

// 3D hero: loaded after first paint so text and layout never wait for WebGL.
const canvas = document.querySelector<HTMLCanvasElement>('#scene')
if (canvas) {
  import('./scene')
    .then(({ mountScene }) => {
      mountScene(canvas)
      canvas.classList.add('ready')
    })
    .catch(() => canvas.remove()) // no WebGL: the static backdrop stays
}

// tilt: cards lean toward the pointer (CSS uses --rx/--ry)
if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
  for (const el of document.querySelectorAll<HTMLElement>('[data-tilt]')) {
    el.addEventListener('pointermove', e => {
      const r = el.getBoundingClientRect()
      el.style.setProperty('--ry', `${((e.clientX - r.left) / r.width - 0.5) * 10}deg`)
      el.style.setProperty('--rx', `${(0.5 - (e.clientY - r.top) / r.height) * 10}deg`)
    })
    el.addEventListener('pointerleave', () => {
      el.style.setProperty('--rx', '0deg')
      el.style.setProperty('--ry', '0deg')
    })
  }
}

// tabs (deploy targets): accessible tablist with arrow-key support
for (const list of document.querySelectorAll<HTMLElement>('[role=tablist]')) {
  const tabs = [...list.querySelectorAll<HTMLButtonElement>('[role=tab]')]
  const select = (t: HTMLButtonElement) => {
    for (const x of tabs) {
      const on = x === t
      x.setAttribute('aria-selected', String(on))
      x.tabIndex = on ? 0 : -1
      document.getElementById(x.getAttribute('aria-controls')!)!.hidden = !on
    }
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(t))
    t.addEventListener('keydown', e => {
      const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
      if (!d) return
      const n = tabs[(i + d + tabs.length) % tabs.length]
      select(n)
      n.focus()
    })
  })
}

// filter chips (integrations page)
const chips = document.querySelectorAll<HTMLButtonElement>('[data-filter]')
for (const c of chips) {
  c.addEventListener('click', () => {
    for (const x of chips) x.setAttribute('aria-pressed', String(x === c))
    const f = c.dataset.filter
    for (const card of document.querySelectorAll<HTMLElement>('[data-cat]')) card.hidden = f !== 'all' && card.dataset.cat !== f
  })
}

// copy buttons on code blocks
for (const b of document.querySelectorAll<HTMLButtonElement>('[data-copy]')) {
  b.addEventListener('click', async () => {
    const code = document.getElementById(b.dataset.copy!)?.textContent ?? ''
    await navigator.clipboard.writeText(code.trim())
    b.textContent = 'Copied'
    setTimeout(() => (b.textContent = 'Copy'), 1500)
  })
}

// reveal on scroll
const io = new IntersectionObserver(es => es.forEach(e => e.isIntersecting && (e.target.classList.add('in'), io.unobserve(e.target))), { rootMargin: '0px 0px -8% 0px' })
document.querySelectorAll('.reveal').forEach(el => io.observe(el))
