import fs from 'node:fs'
import path from 'node:path'
import { parse } from 'yaml'

// Read api/openapi.yaml at build time; the API reference page and search index render from it.
type Obj = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

export interface Param { name: string; in: string; required: boolean; description: string; type: string }
export interface Field { name: string; type: string; required: boolean; description: string }
export interface Operation {
  id: string; method: string; path: string; tag: string; summary: string; description: string; role: string
  auth: string; params: Param[]; body?: string; bodyFields: Field[]; status: string; response?: string
}

export const spec: Obj = parse(fs.readFileSync(path.join(process.cwd(), '..', 'api', 'openapi.yaml'), 'utf8'))
const schemas: Obj = spec.components?.schemas ?? {}

const refName = (r: string) => r.split('/').pop() as string
const resolve = (o: Obj | undefined): Obj | undefined => (o?.$ref ? resolve(spec.components?.[o.$ref.split('/')[2]]?.[refName(o.$ref)]) : o)

/** typeOf renders a schema as a short type string: Run, Run[], string, "HELD | BREACHED". */
export function typeOf(s: Obj | undefined): string {
  if (!s) return 'any'
  if (s.$ref) return refName(s.$ref)
  if (s.enum) return s.enum.filter((v: unknown) => v !== null).map((v: unknown) => JSON.stringify(v)).join(' | ')
  if (s.type === 'array') return `${typeOf(s.items)}[]`
  if (Array.isArray(s.type)) return s.type.filter((t: string) => t !== 'null').join(' | ') + (s.type.includes('null') ? ' (nullable)' : '')
  if (s.oneOf || s.anyOf) return (s.oneOf ?? s.anyOf).map(typeOf).join(' | ')
  return s.format ? `${s.type} (${s.format})` : (s.type ?? 'object')
}

export function fields(s: Obj | undefined): Field[] {
  const o = resolve(s)
  if (!o?.properties) return []
  const req: string[] = o.required ?? []
  return Object.entries(o.properties as Obj).map(([name, p]) => ({ name, type: typeOf(p), required: req.includes(name), description: (p.description ?? '').trim() }))
}

const methods = ['get', 'post', 'put', 'patch', 'delete']

export const operations: Operation[] = Object.entries(spec.paths as Obj).flatMap(([p, item]) => methods.filter(m => item[m]).map(m => {
  const op = item[m]
  const params = [...(item.parameters ?? []), ...(op.parameters ?? [])].map(resolve).filter(Boolean).map(x => ({
    name: x!.name, in: x!.in, required: !!x!.required, description: (x!.description ?? '').trim(), type: typeOf(x!.schema),
  }))
  const bodySchema = op.requestBody?.content?.['application/json']?.schema
  const ok = Object.keys(op.responses ?? {}).find(c => c.startsWith('2')) ?? ''
  const okContent = resolve(op.responses?.[ok])?.content
  const okSchema = okContent?.['application/json']?.schema ?? (Object.values(okContent ?? {}) as Obj[])[0]?.schema
  const sec: Obj[] = op.security ?? spec.security ?? []
  return {
    id: op.operationId, method: m.toUpperCase(), path: p, tag: op.tags?.[0] ?? 'Other', summary: op.summary ?? '', description: (op.description ?? '').trim(),
    role: String(op['x-required-role'] ?? 'public'),
    auth: sec.length ? sec.flatMap(Object.keys).join(' or ') : 'none',
    params, body: bodySchema ? typeOf(bodySchema) : undefined, bodyFields: bodySchema?.$ref ? [] : fields(bodySchema),
    status: ok, response: okSchema ? typeOf(okSchema) : undefined,
  }
}))

export const tags: string[] = (spec.tags ?? []).map((t: Obj) => t.name).filter((t: string) => operations.some(o => o.tag === t))
export const tagId = (t: string) => 'tag-' + t.toLowerCase().replace(/[^a-z0-9]+/g, '-')
export const schemaNames = Object.keys(schemas).sort()
export { schemas }
