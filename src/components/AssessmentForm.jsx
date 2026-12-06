import React, { useEffect, useRef, useState } from 'react';
import { AlertCircle, ArrowRight, Check, Globe2, Loader2, ShieldCheck } from 'lucide-react';

function validateAddress(value) {
  const target = value.trim();
  if (!target) return 'Enter a website address to continue.';
  let parsed;
  try {
    parsed = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(target) ? target : `https://${target}`);
  } catch {
    return 'Enter a valid domain, such as example.com.';
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname.includes('.')) return 'Enter a public website using HTTP or HTTPS.';
  if (parsed.username || parsed.password) return 'Website addresses cannot contain a username or password.';
  if (parsed.port && !['80', '443'].includes(parsed.port)) return 'Only standard HTTP and HTTPS ports are supported.';
  return '';
}

export default function AssessmentForm({ onAssess, isScanning, error, saved = true, compact = false }) {
  const [target, setTarget] = useState(() => {
    try {
      return sessionStorage.getItem('testerscan.pendingTarget') || '';
    } catch {
      return '';
    }
  });
  const [authorized, setAuthorized] = useState(false);
  const [localError, setLocalError] = useState('');
  const [authError, setAuthError] = useState(false);
  const urlInputRef = useRef(null);
  const authInputRef = useRef(null);
  const message = localError || error;

  useEffect(() => {
    try {
      sessionStorage.removeItem('testerscan.pendingTarget');
    } catch {
      // The prefilled value remains available in component state.
    }
  }, []);

  const submit = (event) => {
    event.preventDefault();
    const validationError = validateAddress(target);
    if (validationError) {
      setAuthError(false);
      setLocalError(validationError);
      urlInputRef.current?.focus();
      return;
    }
    if (!authorized) {
      setAuthError(true);
      setLocalError('Confirm that you own this website or have permission to assess it.');
      authInputRef.current?.focus();
      return;
    }
    setAuthError(false);
    setLocalError('');
    onAssess(target.trim());
  };

  return (
    <form className={`assessment-form${compact ? ' assessment-form--compact' : ''}`} onSubmit={submit} noValidate>
      <div className="assessment-form__label-row"><label htmlFor={compact ? 'target-url-compact' : 'target-url'}>Website address</label><span><ShieldCheck size={13} /> Read-only</span></div>
      <div className={`url-input${message && !authError ? ' has-error' : ''}`}>
        <Globe2 size={17} aria-hidden="true" />
        <input ref={urlInputRef} id={compact ? 'target-url-compact' : 'target-url'} type="url" inputMode="url" autoComplete="url" placeholder="https://your-domain.com" value={target} onChange={(event) => { setTarget(event.target.value); if (localError && !authError) setLocalError(''); }} aria-describedby={message ? 'assessment-form-error' : undefined} aria-invalid={Boolean(message && !authError)} disabled={isScanning} />
        <button className="button button--primary" type="submit" disabled={isScanning}>
          {isScanning ? <><Loader2 size={16} className="spin" /> Checking</> : <>Assess website <ArrowRight size={15} /></>}
        </button>
      </div>
      <label className={`authorization-check${authError ? ' is-required' : ''}`}>
        <input ref={authInputRef} type="checkbox" checked={authorized} onChange={(event) => { setAuthorized(event.target.checked); setAuthError(false); if (localError) setLocalError(''); }} disabled={isScanning} />
        <span className="authorization-check__box"><Check size={12} /></span>
        <span>I own this website or have explicit permission to assess it.</span>
      </label>
      {isScanning && <div className="assessment-status" role="status"><span className="assessment-status__pulse" /> Inspecting public DNS and homepage response headers…</div>}
      {message && <div className="form-error" id="assessment-form-error" role="alert"><AlertCircle size={15} />{message}</div>}
      {!saved && !message && <div className="form-note"><AlertCircle size={14} /> Report completed, but browser storage is full. Download the report to keep a copy.</div>}
      {!compact && <div className="assessment-form__scope"><span className="scope-check"><Check size={13} /></span><span>Homepage headers + public DNS records</span><span className="scope-separator">·</span><span>No crawling, port probes, or exploit tests</span></div>}
    </form>
  );
}
