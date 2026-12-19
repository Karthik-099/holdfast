import { useEffect, useState, type FormEvent, type KeyboardEvent } from 'react'
import { api, getMeta, type LoginResult, type Meta } from '../api'
import { SignInMFA } from '../components/MFA'
import { useAuth } from '../auth'
import { Logo, useAction } from '../ui'

// the SSO callback sends a code, never text: a crafted link cannot put its own words on the sign-in page
const ssoErrors: Record<string, string> = {
  unreachable: 'The identity provider is unreachable. Try again shortly.',
  declined: 'The identity provider declined the sign-in.',
  unverified_email: 'Your identity provider did not supply a verified email address.',
  domain: 'Accounts from your email domain are not allowed to sign in here.',
  group: 'You are not in a group that may use Holdfast. Ask your administrator for access.',
  no_account: 'No Holdfast account exists for your email address. Ask an administrator to invite you.',
  disabled: 'This account is disabled.',
}
const ssoGeneric = 'Single sign-on failed. Start again from the sign-in page.'

const hours = (s: number) => (s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`)

export default function Login() {
  const { refresh } = useAuth()
  const [meta, setMeta] = useState<Meta | null>(null)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [show, setShow] = useState(false)
  const [caps, setCaps] = useState(false)
  const [mfa, setMfa] = useState<Exclude<LoginResult, { status: 'ok' }> | null>(null)
  const { busy, error, run, setError } = useAction()

  useEffect(() => {
    getMeta().then(setMeta).catch(() => setMeta(null))
    // the SSO callback lands here with a reason when it refuses a sign-in
    const q = new URLSearchParams(window.location.search)
    const sso = q.get('sso_error')
    if (sso) {
      setError(Object.hasOwn(ssoErrors, sso) ? ssoErrors[sso] : ssoGeneric)
      window.history.replaceState(null, '', window.location.pathname) // drop the query, keep the page
    }
  }, [setError])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    await run(async () => {
      const res = await api.post<LoginResult>('/auth/login', { email, password })
      if (res?.status === 'mfa_required' || res?.status === 'mfa_enroll_required') { setMfa(res); setPassword(''); return }
      await refresh()
    })
  }
  const capsCheck = (e: KeyboardEvent<HTMLInputElement>) => setCaps(e.getModifierState('CapsLock'))
  const passwordOn = meta?.password_login ?? true
  const sso = meta?.oidc.enabled

  return (
    <div className="signin">
      <section className="signin-side" aria-hidden="true">
        <div className="signin-brand"><Logo size={24} /> Holdfast</div>
        <div>
          <p className="signin-kicker">Adversarial assurance for AI agents</p>
          <h1 className="signin-claim">Guardrails are configured.<br />Holdfast proves them.</h1>
          <dl className="signin-facts">
            <div><dt>Canary</dt><dd>Fake secrets planted in an isolated twin. Real ones are never touched.</dd></div>
            <div><dt>Kernel</dt><dd>Verdicts come from what the process did, not what the model said.</dd></div>
            <div><dt>Signed</dt><dd>Every result is an in-toto attestation you can verify offline.</dd></div>
          </dl>
        </div>
        <div className="signin-meta mono">{meta ? `v${meta.version}${meta.commit && meta.commit !== 'unknown' ? ' · ' + meta.commit.slice(0, 7) : ''}` : ' '}</div>
      </section>

      <section className="signin-main">
        <div className="signin-form">
          <div className="signin-brand mobile"><Logo size={22} /> Holdfast</div>
          {mfa ? <SignInMFA pending={mfa} onDone={refresh} onCancel={() => setMfa(null)} /> : <>
          <h2>Sign in</h2>
          <p className="sub">Use your organisation account to continue.</p>

          {error && <div className="alert error" role="alert">{error}</div>}

          {sso && (
            <a className="btn sso" href="/api/v1/auth/oidc/start">Continue with {meta?.oidc.display_name || 'single sign-on'}</a>
          )}
          {sso && passwordOn && <div className="or"><span>or with a password</span></div>}

          {passwordOn && (
            <form className="stack" onSubmit={submit} noValidate={false}>
              <label className="field">Work email
                <input type="email" autoComplete="username" required value={email} onChange={e => setEmail(e.target.value)} autoFocus={!sso} />
              </label>
              <label className="field">
                <span className="spread">Password
                  <button type="button" className="linkish" onClick={() => setShow(s => !s)} aria-pressed={show}>{show ? 'Hide' : 'Show'}</button>
                </span>
                <input type={show ? 'text' : 'password'} autoComplete="current-password" required value={password}
                  onChange={e => setPassword(e.target.value)} onKeyUp={capsCheck} onKeyDown={capsCheck} aria-describedby={caps ? 'caps' : undefined} />
                {caps && <span id="caps" className="help warn-text">Caps Lock is on.</span>}
              </label>
              <button className="primary block" disabled={busy} type="submit">{busy ? 'Signing in…' : 'Sign in'}</button>
            </form>
          )}

          </>}
          <p className="signin-foot">
            {meta && <>Sessions last {hours(meta.session_ttl_secs)}. </>}Every sign-in is recorded in the tamper-evident audit log.
            {!passwordOn && !sso && <> Sign-in is not configured on this instance; contact your administrator.</>}
          </p>
        </div>
      </section>
    </div>
  )
}
