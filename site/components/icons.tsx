import { asset } from '@/lib/site'

export function Mark({ size = 30 }: { size?: number }) {
  return (
    <span className="brand-mark" style={{ width: size, height: size }} aria-hidden="true">
      <svg width={size * 0.6} height={size * 0.6} viewBox="0 0 32 32">
        <path d="M16 4 6 8.5v6.8C6 21.6 10.2 26.4 16 28c5.8-1.6 10-6.4 10-12.7V8.5z" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinejoin="round" />
        <path d="m11.5 16 3.2 3.2 5.8-6.6" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  )
}

export function Brand({ sym, label }: { sym: string; label?: string }) {
  return <svg role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : true}><use href={`${asset('/logos.svg')}#${sym}`} /></svg>
}

export function Check() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m5 12.5 4.5 4.5L19 7.5" />
    </svg>
  )
}

const paths: Record<string, string> = {
  radar: 'M12 12 19 5M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5',
  bolt: 'M13 2 4 14h7l-1 8 9-12h-7z',
  canary: 'M4 14c2-6 8-9 14-8-1 6-5 11-12 12l-2 2v-6zM14 9h.01',
  seal: 'M12 2 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6zM8.5 12l2.5 2.5L16 9.5',
  pulse: 'M3 12h4l3-8 4 16 3-8h4',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm-9 9h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3Z',
  chat: 'M4 5h16v11H9l-5 4z',
  lock: 'M6 11h12v9H6zM8 11V8a4 4 0 0 1 8 0v3',
  plug: 'M9 2v6M15 2v6M6 8h12v3a6 6 0 0 1-12 0zM12 17v5',
  code: 'm8 8-4 4 4 4M16 8l4 4-4 4M14 4l-4 16',
  shield: 'M12 3 5 6v6c0 4.5 3 8 7 9 4-1 7-4.5 7-9V6z',
  eye: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z',
}

export function Icon({ name, size = 22 }: { name: keyof typeof paths | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name] ?? paths.shield} />
    </svg>
  )
}
