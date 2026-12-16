import { asset } from '@/lib/site'

export function Mark({ size = 30 }: { size?: number }) {
  // eslint-disable-next-line @next/next/no-img-element
  return <img className="brand-mark" src={asset('/favicon.svg')} width={size} height={size} alt="" aria-hidden="true" />
}

/** A real brand logo from public/logos (see NOTICE.md). Decorative unless `alt` is given. */
export function Logo({ name, alt = '', size = 24 }: { name: string; alt?: string; size?: number }) {
  // eslint-disable-next-line @next/next/no-img-element
  return <img className="logo-img" src={asset(`/logos/${name}.svg`)} width={size} height={size} alt={alt} loading="lazy" decoding="async" />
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
  agent: 'M12 3v3M7 9h10a3 3 0 0 1 3 3v4a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3v-4a3 3 0 0 1 3-3ZM9 14h.01M15 14h.01',
  box: 'M12 3 4 7.5v9L12 21l8-4.5v-9zM4 7.5 12 12l8-4.5M12 12v9',
  path: 'M5 6a2 2 0 1 0 0 .01M19 18a2 2 0 1 0 0 .01M5 8v3a3 3 0 0 0 3 3h8a3 3 0 0 1 3 3v-1',
  wire: 'M3 12h4l2-5 4 10 2-5h6M12 3v2M12 19v2',
  cal: 'M5 5h14v15H5zM5 10h14M9 3v4M15 3v4',
  eye: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z',
}

export function Icon({ name, size = 22 }: { name: keyof typeof paths | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name] ?? paths.shield} />
    </svg>
  )
}
