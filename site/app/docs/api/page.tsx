import type { Metadata } from 'next'
import { pageMeta } from '@/lib/seo'
import { fields, operations, schemaNames, schemas, spec, tagId, tags, type Field } from '@/lib/openapi'
import AskAI from '@/components/AskAI'
import { repo } from '@/lib/site'

export const metadata: Metadata = pageMeta({
  title: 'API reference · Docs',
  description: 'Every Holdfast control-plane endpoint with its method, path, required role, authentication, parameters and schemas, generated from api/openapi.yaml.',
  path: 'docs/api/',
})

const roleClass = (r: string) => r.toLowerCase()

function FieldTable({ rows }: { rows: Field[] }) {
  if (!rows.length) return null
  return (
    <table className="api-fields">
      <thead><tr><th>Field</th><th>Type</th><th>Notes</th></tr></thead>
      <tbody>{rows.map(f => (
        <tr key={f.name}><td><code>{f.name}</code>{f.required && <span className="api-req">required</span>}</td><td><TypeRef t={f.type} /></td><td>{f.description}</td></tr>
      ))}</tbody>
    </table>
  )
}

// Link schema names inside a type string (Run[] → Run) to their definition below.
function TypeRef({ t }: { t: string }) {
  const name = t.replace(/\[\]$/, '')
  return schemaNames.includes(name) ? <a className="api-type" href={`#schema-${name}`}>{t}</a> : <code className="api-type">{t}</code>
}

export default function ApiReference() {
  const intro = String(spec.info?.description ?? '').split('\n\n').filter(Boolean)
  return (
    <article className="docs-article api">
      <p className="eyebrow">Docs · Reference</p>
      <h1>API reference</h1>
      <p className="docs-lede">{operations.length} operations of the control plane, generated at build time from <a href={`${repo}/blob/main/api/openapi.yaml`}>api/openapi.yaml</a> (OpenAPI {spec.openapi}).</p>
      <AskAI path="/docs/api/" md />
      <div className="api-intro">
        {intro.map((p, i) => <p key={i}>{p.replace(/\*\*/g, '').replace(/`/g, '')}</p>)}
      </div>
      <nav className="docs-onpage" aria-label="Endpoint groups">
        <span>Groups</span>
        {tags.map(t => <a key={t} href={`#${tagId(t)}`}>{t}</a>)}
        <a href="#schemas">Schemas</a>
      </nav>

      {tags.map(t => (
        <section key={t} aria-labelledby={tagId(t)}>
          <h2 id={tagId(t)}>{t}</h2>
          {operations.filter(o => o.tag === t).map(o => (
            <div className="api-op" id={o.id} key={o.id}>
              <h3><span className={`api-m ${o.method.toLowerCase()}`}>{o.method}</span> <code>{o.path}</code></h3>
              <p className="api-sum">{o.summary}</p>
              {o.description && <p className="api-desc">{o.description}</p>}
              <dl className="api-meta">
                <div><dt>Role</dt><dd><span className={`api-role ${roleClass(o.role)}`}>{o.role}</span></dd></div>
                <div><dt>Auth</dt><dd>{o.auth}</dd></div>
                {o.body && <div><dt>Body</dt><dd><TypeRef t={o.body} /></dd></div>}
                {o.status && <div><dt>Returns</dt><dd>{o.status}{o.response && <> · <TypeRef t={o.response} /></>}</dd></div>}
              </dl>
              {o.params.length > 0 && (
                <table className="api-fields">
                  <thead><tr><th>Parameter</th><th>In</th><th>Type</th><th>Notes</th></tr></thead>
                  <tbody>{o.params.map(p => (
                    <tr key={p.in + p.name}><td><code>{p.name}</code>{p.required && <span className="api-req">required</span>}</td><td>{p.in}</td><td><TypeRef t={p.type} /></td><td>{p.description}</td></tr>
                  ))}</tbody>
                </table>
              )}
              <FieldTable rows={o.bodyFields} />
            </div>
          ))}
        </section>
      ))}

      <section aria-labelledby="schemas">
        <h2 id="schemas">Schemas</h2>
        {schemaNames.map(n => (
          <div className="api-op" id={`schema-${n}`} key={n}>
            <h3><code>{n}</code></h3>
            {schemas[n].description && <p className="api-desc">{String(schemas[n].description).trim()}</p>}
            {schemas[n].enum && <p className="api-desc">One of: {schemas[n].enum.filter((v: unknown) => v !== null).map((v: unknown) => JSON.stringify(v)).join(', ')}</p>}
            <FieldTable rows={fields(schemas[n])} />
          </div>
        ))}
      </section>
    </article>
  )
}
