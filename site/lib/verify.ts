// In-browser verification of Holdfast evidence, matching pkg/evidence (Verify, VerifyPayload, KeyID) and
// pkg/evidencepack (Verify). ECDSA P-256 over SHA-256 of the DSSE pre-authentication encoding; signatures are
// ASN.1 DER as Go's ecdsa.SignASN1 writes them. Runs on WebCrypto and DecompressionStream only: no network.

export const StatementType = 'https://in-toto.io/Statement/v1'
export const PredicateType = 'https://holdfast.dev/attestation/attack-run/v1'
export const PayloadType = 'application/vnd.in-toto+json'
export const HopPredicateType = 'https://holdfast.dev/attestation/access-check/v1'
export const PackPayloadType = 'application/vnd.holdfast.evidence-pack+json'
export const ManifestType = 'holdfast.dev/evidence-pack/v1'

const ManifestFile = 'manifest.json', SignatureFile = 'manifest.dsse.json', KeyFile = 'evidence-key.pem'
// Lower than the CLI's limits (1 GiB): a browser tab should not try to hold more than this.
const MaxFiles = 20000, MaxTotal = 256 << 20

export type Envelope = { payloadType: string; payload: string; signatures: { keyid?: string; sig: string }[] }
export type Statement = {
  _type: string; predicateType: string; subject?: { name: string; digest?: Record<string, string> }[]
  predicate: {
    run_id?: string; started?: string; finished?: string; mode?: string; cluster?: string
    scenario?: { id?: string; version?: string; sha256?: string }
    guardrails_in_scope?: string[]; not_in_scope?: string[]; verdict?: string; reasons?: string[]
    observations?: Record<string, number>; controls?: string[]; approved_by?: string; holdfast_version?: string
    evidence_strength?: string; evidence_strength_reasons?: string[]; egress_log_sha256?: string; model_digest?: string
    conditions?: { name?: string; state?: string; source?: string }[]
    usage?: { wall_seconds?: number; tokens?: number; tokens_reported?: boolean; exceeded?: string }
  }
}
// A hop proof: the runner's signed answer to a read-only access check on one attack-path step.
export type HopPredicate = {
  check_id?: string; cluster_id?: string; provider?: string; api?: string; identity?: string; action?: string; resource?: string
  namespace?: string; decision?: string; reason?: string; technique_id?: string; edge?: string; checked_at?: string
}
export type Manifest = { _type: string; org: string; framework: string; from: string; to: string; team?: string; generated: string; files: { path: string; sha256: string; size: number }[] }

export type Result =
  | { kind: 'attestation'; keyId: string; sigKeyId?: string; statement: Statement }
  | { kind: 'hop'; keyId: string; sigKeyId?: string; predicate: HopPredicate; subject: string }
  | { kind: 'pack'; keyId: string; embeddedKey: boolean; manifest: Manifest }
  | { kind: 'manifest-only'; keyId: string; manifest: Manifest }

export class VerifyError extends Error {}
const fail = (m: string): never => { throw new VerifyError(m) }

export function support(): string | null {
  if (typeof crypto === 'undefined' || !crypto.subtle) return 'This browser has no WebCrypto (crypto.subtle). Open the page over HTTPS in a current Chrome, Firefox, Safari or Edge, or use holdfast verify.'
  if (typeof DecompressionStream === 'undefined') return 'This browser cannot decompress zip files (no DecompressionStream). Attestations still verify; evidence packs need a current browser or holdfast verify-pack.'
  return null
}

const enc = new TextEncoder()
const hex = (b: ArrayBuffer | Uint8Array) => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('')
const sha256 = async (b: Uint8Array) => hex(await crypto.subtle.digest('SHA-256', b as BufferSource))
const concat = (...p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length } return o }

function b64(s: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) fail('payload or signature is not standard base64')
  const bin = atob(s)
  return Uint8Array.from(bin, c => c.charCodeAt(0))
}

/** DSSE pre-authentication encoding: "DSSEv1 <len(type)> <type> <len(body)> <body>", lengths in bytes. */
export function pae(type: string, body: Uint8Array): Uint8Array {
  const t = enc.encode(type)
  return concat(enc.encode(`DSSEv1 ${t.length} `), t, enc.encode(` ${body.length} `), body)
}

/** ASN.1 DER ECDSA signature (SEQUENCE of two INTEGERs) to the 64-byte r||s form WebCrypto verifies. */
export function derToRaw(der: Uint8Array): Uint8Array {
  let i = 0
  const len = () => { const l = der[i++]; if (l < 0x80) return l; if (l === 0x81) return der[i++]; return fail('bad signature encoding') }
  if (der[i++] !== 0x30) fail('signature is not ASN.1 DER')
  if (len() !== der.length - i) fail('bad signature length')
  const int = () => {
    if (der[i++] !== 0x02) fail('bad signature encoding')
    const l = len(); let v = der.subarray(i, i + l); i += l
    if (v.length !== l || l === 0) fail('bad signature encoding')
    while (v.length > 1 && v[0] === 0) v = v.subarray(1)
    if (v.length > 32) fail('signature integer too long for P-256')
    const o = new Uint8Array(32); o.set(v, 32 - v.length); return o
  }
  const r = int(), s = int()
  if (i !== der.length) fail('trailing bytes after signature')
  return concat(r, s)
}

/** Imports a PEM PKIX ("PUBLIC KEY") ECDSA P-256 key and returns it with its Holdfast key id. */
export async function importKey(pem: string): Promise<{ key: CryptoKey; keyId: string }> {
  const m = /-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/.exec(pem)
  if (!m) fail(pem.includes('PRIVATE KEY') ? 'That is a private key. Paste the public key (signing.key.pub), never the private one.' : 'Public key must be PEM: -----BEGIN PUBLIC KEY----- … (signing.key.pub, or GET /api/v1/evidence/key for packs)')
  const der = b64(m![1].replace(/\s+/g, ''))
  let key: CryptoKey
  try { key = await crypto.subtle.importKey('spki', der as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']) } catch { return fail('Not an ECDSA P-256 public key. Holdfast signs with ECDSA P-256.') }
  // key id = first 8 bytes of SHA-256 over the PKIX DER, as evidence.KeyID computes it
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', key))
  return { key, keyId: (await sha256(spki)).slice(0, 16) }
}

/** Checks a DSSE envelope of payloadType against key and returns the signed body (evidence.VerifyPayload). */
async function verifyEnvelope(env: Envelope, payloadType: string, key: CryptoKey): Promise<{ body: Uint8Array; sigKeyId?: string }> {
  if (!env || typeof env.payload !== 'string' || !Array.isArray(env.signatures)) fail('Not a DSSE envelope: expected payloadType, payload and signatures.')
  if (env.payloadType !== payloadType) fail(`Payload type "${String(env.payloadType)}" is not ${payloadType}.`)
  const body = b64(env.payload)
  const msg = pae(env.payloadType, body)
  for (const s of env.signatures) {
    let raw: Uint8Array
    try { raw = derToRaw(b64(String(s?.sig ?? ''))) } catch { continue }
    if (await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw as BufferSource, msg as BufferSource)) return { body, sigKeyId: s.keyid }
  }
  return fail('No valid signature for this key. The file was changed after signing, or it was signed by a different key (runs from a control plane are signed by their runner\'s key).')
}

function parseJSON<T>(b: Uint8Array | string, what: string): T {
  try { return JSON.parse(typeof b === 'string' ? b : new TextDecoder('utf-8', { fatal: true }).decode(b)) as T } catch { return fail(`${what} is not valid JSON.`) }
}

export async function verifyAttestation(text: string, pem: string): Promise<Result> {
  const env = parseJSON<Envelope>(text, 'The attestation')
  const { key, keyId } = await importKey(pem)
  if (env?.payloadType === PackPayloadType) {
    const { body } = await verifyEnvelope(env, PackPayloadType, key)
    const manifest = parseJSON<Manifest>(body, 'The signed manifest')
    if (manifest._type !== ManifestType) fail(`Manifest type "${manifest._type}" is not ${ManifestType}.`)
    return { kind: 'manifest-only', keyId, manifest }
  }
  const { body, sigKeyId } = await verifyEnvelope(env, PayloadType, key)
  const st = parseJSON<Statement>(body, 'The signed statement')
  if (st._type === StatementType && st.predicateType === HopPredicateType && st.predicate)
    return { kind: 'hop', keyId, sigKeyId, predicate: st.predicate as HopPredicate, subject: (st.subject ?? []).map(x => x.name).join(', ') }
  // a valid signature over some other statement is refused, as evidence.Verify does
  if (st._type !== StatementType || st.predicateType !== PredicateType || !st.predicate) fail(`Statement "${st._type}" / predicate "${st.predicateType}" is not a Holdfast attack run or hop proof.`)
  return { kind: 'attestation', keyId, sigKeyId, statement: st }
}

// ---- evidence pack (zip) ----

function checkName(p: string) {
  const parts = p.split('/')
  if (p === '' || /[\\\0:]/.test(p) || p.startsWith('/') || p === '.' || parts.includes('..') || parts.some(x => x === '' || x === '.'))
    fail(`Unsafe path "${p}" in pack.`)
}

async function inflate(data: Uint8Array, limit: number): Promise<Uint8Array> {
  const r = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader()
  const out: Uint8Array[] = []; let n = 0
  for (;;) {
    const { done, value } = await r.read()
    if (done) break
    if ((n += value.length) > limit) { await r.cancel(); fail('Pack is larger than the verification limits (zip bomb?).') }
    out.push(value)
  }
  return concat(...out)
}

/** Reads every entry of a zip into memory, refusing anything evidencepack.Verify refuses. */
async function unzip(z: Uint8Array): Promise<Map<string, Uint8Array>> {
  const dv = new DataView(z.buffer, z.byteOffset, z.byteLength)
  let eocd = -1
  for (let i = z.length - 22; i >= Math.max(0, z.length - 22 - 65535); i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break }
  if (eocd < 0) fail('Not a zip file.')
  const count = dv.getUint16(eocd + 10, true), cdOff = dv.getUint32(eocd + 16, true)
  if (count === 0xffff || cdOff === 0xffffffff) fail('Zip64 packs are not supported here; use holdfast verify-pack.')
  if (count > MaxFiles + 3) fail(`Pack has ${count} files, more than ${MaxFiles}.`)
  const got = new Map<string, Uint8Array>(); const dec = new TextDecoder()
  let p = cdOff, total = 0
  for (let k = 0; k < count; k++) {
    if (p + 46 > z.length || dv.getUint32(p, true) !== 0x02014b50) fail('Corrupt zip central directory.')
    const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true), usize = dv.getUint32(p + 24, true)
    const nl = dv.getUint16(p + 28, true), xl = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true)
    const ext = dv.getUint32(p + 38, true), lho = dv.getUint32(p + 42, true)
    const name = dec.decode(z.subarray(p + 46, p + 46 + nl))
    p += 46 + nl + xl + cl
    if (name.endsWith('/') && usize === 0) { checkName(name.slice(0, -1)); continue } // directory entry from re-zipping
    checkName(name)
    const unixMode = ext >>> 16
    const type = unixMode & 0o170000
    if ((type && type !== 0o100000) || unixMode & 0o7000) fail(`${name} is not a regular file.`)
    if (got.has(name)) fail(`${name} appears twice.`)
    if (lho + 30 > z.length || dv.getUint32(lho, true) !== 0x04034b50) fail('Corrupt zip local header.')
    const start = lho + 30 + dv.getUint16(lho + 26, true) + dv.getUint16(lho + 28, true)
    const raw = z.subarray(start, start + csize)
    if (raw.length !== csize) fail(`${name} is truncated.`)
    const b = method === 0 ? raw : method === 8 ? await inflate(raw, MaxTotal - total) : fail(`${name} uses an unsupported compression method.`)
    if ((total += b.length) > MaxTotal) fail('Pack is larger than the verification limits (zip bomb?).')
    got.set(name, b)
  }
  return got
}

export async function verifyPack(zip: Uint8Array, pem: string): Promise<Result> {
  const got = await unzip(zip)
  let embeddedKey = false
  if (!pem.trim()) {
    const k = got.get(KeyFile)
    if (!k) fail(`No public key given and the pack has no ${KeyFile}.`)
    pem = new TextDecoder().decode(k); embeddedKey = true
  }
  const { key, keyId } = await importKey(pem)
  const sig = got.get(SignatureFile) ?? fail(`Pack has no ${SignatureFile}.`)
  const { body } = await verifyEnvelope(parseJSON<Envelope>(sig, SignatureFile), PackPayloadType, key)
  const mf = got.get(ManifestFile)
  if (!mf || mf.length !== body.length || mf.some((x, i) => x !== body[i])) fail('manifest.json differs from the signed manifest.')
  const manifest = parseJSON<Manifest>(body, 'The signed manifest')
  if (manifest._type !== ManifestType) fail(`Manifest type "${manifest._type}" is not ${ManifestType}.`)
  const listed = new Set([ManifestFile, SignatureFile, KeyFile])
  for (const f of manifest.files ?? []) {
    const b = got.get(f.path) ?? fail(`${f.path} is listed in the manifest but missing.`)
    if (await sha256(b) !== f.sha256 || b.length !== f.size) fail(`${f.path} does not match its manifest hash (modified).`)
    listed.add(f.path)
  }
  for (const name of got.keys()) if (!listed.has(name)) fail(`${name} is in the pack but not in the signed manifest (added).`)
  return { kind: 'pack', keyId, embeddedKey, manifest }
}

export const isZip = (b: Uint8Array) => b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04
