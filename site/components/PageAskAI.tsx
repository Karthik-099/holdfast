'use client'
import { usePathname } from 'next/navigation'
import AskAI from './AskAI'

/** Ask AI for pages whose templates do not place it themselves (docs and attack pages do). */
export default function PageAskAI() {
  const path = usePathname() || '/'
  if (path.startsWith('/docs') || path.startsWith('/attacks')) return null
  return <div className="wrap page-ask-ai"><AskAI path={path.endsWith('/') ? path : `${path}/`} /></div>
}
