import { useCallback, useState, type FormEvent } from 'react'
import { api, ApiError, type StepUp } from '../api'
import { ErrorBox, Modal, useAction } from '../ui'

// base64url without padding, the encoding the server uses for every WebAuthn field.
export function b64u(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
export function fromB64u(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
  return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer
}

const demo = !!import.meta.env.VITE_DEMO

// securityKeyAssertion signs a fresh server challenge with a registered security key (or passkey).
// begin fetches the challenge; sign-in passes its own (POST /auth/mfa/webauthn with the pending mfa_token).
export async function securityKeyAssertion(begin: () => Promise<unknown> = () => api.post('/webauthn/assert/begin', {})): Promise<NonNullable<StepUp['webauthn']>> {
  const { publicKey } = await begin() as { publicKey: Record<string, any> } // eslint-disable-line @typescript-eslint/no-explicit-any
  if (demo) return { credential_id: 'demo', client_data_json: 'demo', authenticator_data: 'demo', signature: 'demo' } // the demo skips the browser ceremony
  const opts: PublicKeyCredentialRequestOptions = {
    ...publicKey, challenge: fromB64u(publicKey.challenge),
    allowCredentials: (publicKey.allowCredentials ?? []).map((c: { id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }) => ({ ...c, id: fromB64u(c.id) })),
  }
  const cred = await navigator.credentials.get({ publicKey: opts }) as PublicKeyCredential | null
  if (!cred) throw new Error('No security key answered.')
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    credential_id: b64u(cred.rawId), client_data_json: b64u(r.clientDataJSON), authenticator_data: b64u(r.authenticatorData),
    signature: b64u(r.signature), ...(r.userHandle ? { user_handle: b64u(r.userHandle) } : {}),
  }
}

const isStepUp = (e: unknown) => e instanceof ApiError && e.status === 403 && e.message.startsWith('step-up required')

// useStepUp: withStepUp(fn) calls fn(); when the server answers "step-up required" it asks the user to prove it is them
// (password, security key or SSO) and calls fn(step_up) again. Render `stepUpModal` in the page.
export function useStepUp() {
  const [ask, setAsk] = useState<{ why: string; resolve: (s: StepUp) => void; reject: (e: Error) => void } | null>(null)
  const withStepUp = useCallback(async <T,>(fn: (step_up?: StepUp) => Promise<T>): Promise<T> => {
    try {
      return await fn()
    } catch (e) {
      if (!isStepUp(e)) throw e
      let why = (e as Error).message
      for (;;) { // ask again while the proof is rejected (wrong password), until it works or the user cancels
        const s = await new Promise<StepUp>((resolve, reject) => setAsk({ why, resolve, reject }))
        try { return await fn(s) } catch (e2) { if (!isStepUp(e2)) throw e2; why = (e2 as Error).message }
      }
    }
  }, [])
  const stepUpModal = ask && <StepUpModal why={ask.why}
    onDone={s => { setAsk(null); ask.resolve(s) }}
    onCancel={() => { setAsk(null); ask.reject(new Error('Cancelled: confirming it is you is required for this action, so nothing was changed.')) }} />
  return { withStepUp, stepUpModal }
}

function StepUpModal({ why, onDone, onCancel }: { why: string; onDone: (s: StepUp) => void; onCancel: () => void }) {
  const [password, setPassword] = useState('')
  const act = useAction()
  const submit = (e: FormEvent) => { e.preventDefault(); if (password) onDone({ password }) }
  const key = async () => { const w = await act.run(securityKeyAssertion); if (w) onDone({ webauthn: w }) }
  return (
    <Modal title="Confirm it is you" onClose={onCancel}>
      <div className="stack">
        <p className="sub">This action is sensitive, so Holdfast asks you to prove you are still at the keyboard. <span className="muted">({why})</span></p>
        <ErrorBox error={act.error} />
        <form className="stack" onSubmit={submit}>
          <label className="field">Password<input type="password" autoComplete="current-password" autoFocus value={password} onChange={e => setPassword(e.target.value)} /></label>
          <div className="row" style={{ justifyContent: 'flex-end' }}><button className="primary" disabled={!password}>Confirm with password</button></div>
        </form>
        <div className="row">
          <button type="button" disabled={act.busy} onClick={key}>Use security key</button>
          {!demo && <a className="btn" href="/api/v1/auth/oidc/start?reauth=1">Re-sign in with SSO</a>}
        </div>
        {!demo && <p className="muted" style={{ fontSize: 12.5 }}>After signing in again with SSO, repeat the action: your fresh sign-in counts as the confirmation.</p>}
      </div>
    </Modal>
  )
}
