import type { ReactNode } from 'react'
import DocsSidebar from '@/components/DocsSidebar'
import './docs.css'

export default function DocsLayout({ children }: { children: ReactNode }) {
  return (
    <div className="docs wrap">
      <DocsSidebar />
      <div className="docs-main">{children}</div>
    </div>
  )
}
