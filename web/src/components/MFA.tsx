import { useState, type FormEvent } from 'react'
import { api, type LoginResult, type TotpEnrolment } from '../api'
import { useAction } from '../ui'
import { securityKeyAssertion } from './StepUp'

type Pending = Exclude<LoginResult, { status: 'ok' }>

function CopyButton({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  return <button type="button" className="small" onClick={() => navigator.clipboard.writeText(value).then(() => setCopied(true))}>{copied ? 'Copied' : label}</button>
}

// TotpSecret shows what an authenticator app needs. No QR library is bundled, so the user pastes the key or opens the link.
export function TotpSecret({ e }: { e: TotpEnrolment }) {
  return (
    <div className="stack" style={{ gap: 8 }}>
      <p className="sub" style={{ margin: 0 }}>Add Holdfast to your authenticator app (1Password, Authy, Google Authenticator…) with this setup key, or open the link on a device that has the app.</p>
      <div className="secret mono" aria-label="Setup key">{e.secret.replace(/(.{4})/g, '$1 ').trim()}</div>
      <div className="row"><CopyButton value={e.secret} label="Copy setup key" /><CopyButton value={e.otpauth_url} label="Copy otpauth:// link" /><a className="btn small" href={e.otpauth_url}>Open in authenticator</a></div>
    </div>
  )
}

export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="alert warn">Save these recovery codes somewhere safe. Each signs you in once if you lose your device. They are shown once and cannot be retrieved later.</div>
      <div className="secret mono" style={{ whiteSpace: 'pre-wrap' }}>{codes.join('\n')}</div>
      <div className="row"><CopyButton value={codes.join('\n')} label="Copy codes" /><button type="button" className="primary" onClick={onDone}>I have saved them</button></div>
    </div>
  )
}

const codeInput = { inputMode: 'numeric' as const, autoComplete: 'one-time-code', pattern: '[0-9 ]{6,7}', maxLength: 7, required: true }

// SignInMFA is the second sign-in step: a code, a recovery code or a security key; or first-time enrolment when the org requires MFA.
export function SignInMFA({ pending, onDone, onCancel }: { pending: Pending; onDone: () => void; onCancel: () => void }) {
  const enrol = pending.status === 'mfa_enroll_required'
  const [mode, setMode] = useState<'totp' | 'recovery'>(enrol || pending.methods.includes('totp') ? 'totp' : 'recovery')
  const [code, setCode] = useState('')
  const [setup, setSetup] = useState<TotpEnrolment | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const act = useAction()
  const finish = async (body: Record<string, unknown>) => {
    const res = await act.run(() => api.post<{ status: string; recovery_codes?: string[] }>('/auth/mfa', { mfa_token: pending.mfa_token, ...body }))
    if (!res) return
    if (res.recovery_codes?.length) setCodes(res.recovery_codes)
    else onDone()
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    finish(mode === 'recovery' ? { recovery_code: code.trim() } : { code: code.replace(/\s/g, '') })
  }
  const key = async () => {
    const w = await act.run(() => securityKeyAssertion(() => api.post('/auth/mfa/webauthn', { mfa_token: pending.mfa_token })))
    if (w) finish({ webauthn: w })
  }
  const startEnrol = async () => { const s = await act.run(() => api.post<TotpEnrolment>('/auth/mfa/enroll', { mfa_token: pending.mfa_token })); if (s) setSetup(s) }

  if (codes) return <><h2>Two-step verification is on</h2><RecoveryCodes codes={codes} onDone={onDone} /></>
  return (
    <>
      <h2>{enrol ? 'Set up two-step verification' : 'Two-step verification'}</h2>
      <p className="sub">{enrol ? 'Your organisation requires a second factor. Set up an authenticator app to finish signing in.'
        : mode === 'recovery' ? 'Enter one of the recovery codes you saved when you set up two-step verification.' : 'Enter the 6-digit code from your authenticator app.'}</p>
      {act.error && <div className="alert error" role="alert">{act.error}</div>}
      {enrol && !setup ? (
        <button className="primary block" disabled={act.busy} onClick={startEnrol}>Set up authenticator app</button>
      ) : (
        <form className="stack" onSubmit={submit}>
          {setup && <TotpSecret e={setup} />}
          <label className="field">{mode === 'recovery' ? 'Recovery code' : 'Code'}
            {mode === 'recovery'
              ? <input autoFocus autoComplete="off" required value={code} onChange={e => setCode(e.target.value)} placeholder="xxxxx-xxxxx" />
              : <input autoFocus {...codeInput} value={code} onChange={e => setCode(e.target.value)} placeholder="123 456" />}
          </label>
          <button className="primary block" disabled={act.busy} type="submit">{act.busy ? 'Checking…' : 'Verify'}</button>
        </form>
      )}
      <div className="row" style={{ marginTop: 12, flexWrap: 'wrap' }}>
        {!enrol && pending.methods.includes('webauthn') && <button type="button" disabled={act.busy} onClick={key}>Use security key</button>}
        {!enrol && pending.methods.includes('recovery') && <button type="button" className="linkish" onClick={() => { setMode(m => m === 'totp' ? 'recovery' : 'totp'); setCode('') }}>
          {mode === 'totp' ? 'Use a recovery code' : 'Use an authenticator code'}</button>}
        <button type="button" className="linkish" onClick={onCancel}>Start over</button>
      </div>
    </>
  )
}
