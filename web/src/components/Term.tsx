import { useId, type ReactNode } from 'react'
import { GLOSSARY, type TermKey } from '../glossary'

// Term underlines a word and explains it on hover or keyboard focus.
export function Term({ k, children }: { k: TermKey; children?: ReactNode }) {
  const id = useId()
  return (
    <span className="term" tabIndex={0} aria-describedby={id}>
      {children ?? k}
      <span role="tooltip" id={id} className="term-tip">{GLOSSARY[k]}</span>
    </span>
  )
}
