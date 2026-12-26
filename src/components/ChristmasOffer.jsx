import React, { useEffect, useRef, useState } from 'react';
import { ArrowRight, Gift } from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import { christmasOffer, rememberChristmasPlan } from '../lib/christmas';
import { claimChristmasPass, formatDate } from '../services/securityApi';

export function ChristmasOfferLink({ workspace = false }) {
  if (!christmasOffer) return null;
  const label = <>
    <Gift size={15} aria-hidden="true" />
    <span>100% Christmas Discount</span>
    <b aria-hidden="true">100% OFF</b>
    <ArrowRight size={13} aria-hidden="true" />
  </>;

  return workspace
    ? <Link className="christmas-offer" to="/plans" aria-label="100% Christmas Discount on Pro and Max">{label}</Link>
    : <a className="christmas-offer" href="#pricing">{label}</a>;
}

export function ChristmasLabel() {
  return <span className="christmas-label"><Gift size={15} aria-hidden="true" />100% Christmas Discount</span>;
}

export function ChristmasPrice({ original, currency = '₱' }) {
  return <>
    <s>{original}</s>{' '}
    <strong>{currency}0</strong>{' '}
    <span>for 30 days</span>
  </>;
}

const sitekey = import.meta.env.VITE_TURNSTILE_SITE_KEY || (import.meta.env.DEV ? '1x00000000000000000000AA' : '');

function Turnstile({ plan, onToken, onError }) {
  const target = useRef(null);
  useEffect(() => {
    if (!sitekey) return;
    let widget;
    const failed = () => { onToken(''); onError('Cloudflare check unavailable. Reopen this dialog to retry.'); };
    const render = () => {
      if (!target.current) return;
      widget = window.turnstile.render(target.current, {
        sitekey, theme: 'dark', size: 'flexible', action: 'christmas_' + plan,
        callback: value => { onToken(value); onError(''); },
        'expired-callback': () => onToken(''), 'error-callback': failed
      });
    };
    let script = document.querySelector('script[data-christmas-check]');
    if (window.turnstile) render();
    else {
      if (!script) {
        script = document.createElement('script');
        script.dataset.christmasCheck = 'true';
        script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        script.onerror = () => script.remove();
        document.head.appendChild(script);
      }
      script.addEventListener('load', render);
      script.addEventListener('error', failed);
    }
    return () => {
      script?.removeEventListener('load', render);
      script?.removeEventListener('error', failed);
      if (widget != null) window.turnstile.remove(widget);
    };
  }, [plan, onToken, onError]);
  return sitekey ? <div ref={target} /> : <p role="alert">Verification is currently unavailable.</p>;
}

export function ChristmasClaimDialog({ plan, user, onPaid, onClose }) {
  const dialog = useRef(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [token, setToken] = useState('');
  const [challenge, setChallenge] = useState('');
  const [code, setCode] = useState('');
  const [retry, setRetry] = useState(0);
  const [resending, setResending] = useState(false);
  const [reused, setReused] = useState(false);
  const [remaining, setRemaining] = useState(0);
  useEffect(() => {
    if (!remaining) return;
    const timer = setTimeout(() => setRemaining(remaining - 1), 1000);
    return () => clearTimeout(timer);
  }, [remaining]);
  const enteringCode = challenge && !resending;
  const { navigate } = useRouter();
  const name = plan === 'max' ? 'Max' : 'Pro';
  useEffect(() => {
    const modal = dialog.current;
    modal.showModal();
    return () => modal.close();
  }, []);

  function signIn() {
    rememberChristmasPlan(plan);
    if (user?.id) navigate('/login');
    else window.location.assign('/login');
  }

  async function activate() {
    if (!user?.id) return signIn();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      if (!enteringCode) {
        const result = await claimChristmasPass(plan, { token });
        setToken('');
        setCode('');
        setRemaining(result.retryAfter || 60);
        setReused(Boolean(result.reused));
        setResending(false);
        setChallenge(result.challenge);
        return;
      }
      const { user: account } = await claimChristmasPass(plan, { challenge, code });
      if (account.id !== user.id) return window.location.reload();
      onPaid({ christmasUser: account });
    } catch (err) {
      if (err.status === 401) return signIn();
      if (!enteringCode) { setToken(''); setRetry(n => n + 1); }
      if (err.status === 410) { setChallenge(''); setCode(''); setError(err.message); }
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog ref={dialog} className="christmas-preview" aria-label={`TesterScan ${name} Christmas offer`}
      onCancel={(event) => { event.preventDefault(); if (!busy) onClose(); }}>
      <Gift size={24} aria-hidden="true" />
      <h3>100% Christmas Discount</h3>
      <p>TesterScan {name} · {user?.christmasExpiresAt ? `Until ${formatDate(user.christmasExpiresAt)}` : '30 days'}</p>
      <s>{plan === 'max' ? '₱290' : '₱58'}</s>{' '}<strong>₱0 <small>($0 USD)</small></strong>
      <p>One pass per account. No payment or automatic renewal.</p>
      {user?.id && <form id="christmas-check" onSubmit={event => { event.preventDefault(); activate(); }}>
        <p>{enteringCode ? 'Enter the code sent to' : 'Verify your email to activate'} <b>{user.email}</b></p>
        {enteringCode ? <>
          <small>{reused && 'No new email was sent. '}Use the {name} email with subject ending in <b>{challenge.slice(0, 8).toUpperCase()}</b>.</small>
          <input aria-label="Activation code" inputMode="numeric" autoComplete="one-time-code" maxLength={6}
            required pattern="[0-9]{6}" placeholder="000000" value={code} autoFocus
            onPaste={event => {
              const digits = event.clipboardData.getData('text').replace(/[\s-]/g, '');
              event.preventDefault();
              if (/^\d{6}$/.test(digits)) { setCode(digits); setError(''); }
              else { setCode(''); setError('Paste only the six-digit activation code.'); }
            }}
            onChange={event => setCode(event.target.value.replace(/\D/g, ''))} />
          <small>Valid for 5 minutes. We’ll email your confirmation after activation.</small>
          <button type="button" disabled={busy || remaining > 0} onClick={() => { setResending(true); setError(''); }}>
            {remaining ? `Resend available in ${remaining}s` : 'Request a new code'}
          </button>
        </> : <Turnstile key={retry} plan={plan} onToken={setToken} onError={setError} />}
        {resending && <button type="button" disabled={busy} onClick={() => { setResending(false); setToken(''); setError(''); }}>Back to current code</button>}
      </form>}
      {error && <p role="alert">{error}</p>}
      <button type="button" className="button button--primary" disabled={busy || Boolean(user?.id && (enteringCode ? code.length !== 6 : !token))} onClick={activate}>
        {busy ? 'Verifying…' : !user?.id ? 'Sign in to claim' : enteringCode ? `Activate ${name} for free` : 'Send verification code'}
      </button>
      <button type="button" className="button button--secondary" disabled={busy} onClick={onClose}>Cancel</button>
    </dialog>
  );
}
