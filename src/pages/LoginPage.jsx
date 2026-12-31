import React, { useEffect, useRef, useState } from 'react';
import { ArrowLeft, ArrowRight, LockKeyhole, Mail, ShieldCheck } from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import NewYearGreeting from '../components/NewYearGreeting';
import {
  fetchAuthSession,
  GOOGLE_CLIENT_ID,
  requestEmailSignInCode,
  startTikTokSignIn,
  signInWithGoogleCredential,
  verifyEmailSignInCode
} from '../services/securityApi';

const GOOGLE_SCRIPT_ID = 'testerscan-google-identity-services';
const EMAIL_CODE_COOLDOWN_KEY = 'testerscan.email-code-cooldown-until';

function readEmailCodeCooldownSeconds() {
  try {
    const expiresAt = Number(window.localStorage.getItem(EMAIL_CODE_COOLDOWN_KEY)) || 0;
    return Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
  } catch {
    return 0;
  }
}

function validateSignInGmail(rawEmail) {
  const email = String(rawEmail || '').trim().toLowerCase();
  if (!email || email.length > 254 || email.indexOf('@') <= 0 || email.indexOf('@') !== email.lastIndexOf('@')) {
    return 'Enter a valid Gmail address to receive your one-time sign-in code.';
  }

  const atIndex = email.indexOf('@');
  const local = email.slice(0, atIndex);
  if (email.slice(atIndex + 1) !== 'gmail.com') {
    return 'Use a Gmail address to receive your one-time sign-in code.';
  }

  const plusIndex = local.indexOf('+');
  const username = plusIndex >= 0 ? local.slice(0, plusIndex) : local;
  const plusTag = plusIndex >= 0 ? local.slice(plusIndex + 1) : '';
  if (username.length < 6 || username.length > 30) {
    return 'Gmail usernames must be between 6 and 30 characters long.';
  }
  if (
    local.length > 64 ||
    username.startsWith('.') ||
    username.endsWith('.') ||
    username.includes('..') ||
    !/^[a-z0-9.]+$/.test(username) ||
    (plusIndex >= 0 && (!plusTag || plusTag.includes('+') || !/^[a-z0-9._-]+$/.test(plusTag)))
  ) {
    return 'Enter a valid Gmail address to receive your one-time sign-in code.';
  }

  return '';
}

function formatCooldown(seconds) {
  const minutes = Math.floor(seconds / 60);
  const remainingSeconds = seconds % 60;
  return minutes > 0 ? `${minutes}m ${remainingSeconds}s` : `${seconds}s`;
}

function GoogleMark() {
  return (
    <svg className="login-oauth-icon" width="17" height="17" viewBox="0 0 24 24" aria-hidden="true">
      <path fill="#EA4335" d="M12 10.2v3.9h5.4c-.2 1.3-1.6 3.8-5.4 3.8-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.8 3.4 14.6 2.5 12 2.5 6.8 2.5 2.5 6.8 2.5 12s4.3 9.5 9.5 9.5c5.5 0 9.1-3.8 9.1-9.2 0-.6-.1-1.1-.2-1.6H12Z" />
      <path fill="#34A853" d="M3.6 7.9l3.2 2.4C7.7 8 9.7 6 12 6c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.8 3.4 14.6 2.5 12 2.5 8.3 2.5 5.1 4.6 3.6 7.9Z" />
      <path fill="#FBBC05" d="M12 21.5c2.5 0 4.7-.8 6.2-2.3l-2.9-2.4c-.8.6-1.9 1.1-3.3 1.1-3.7 0-5.1-2.5-5.4-3.7l-3.2 2.5c1.6 3 4.8 4.8 8.6 4.8Z" />
      <path fill="#4285F4" d="M21.1 12.3c0-.6-.1-1.1-.2-1.6H12v3.9h5.4c-.3 1.3-1.1 2.3-2.1 3l2.9 2.4c1.7-1.6 2.9-4.1 2.9-7.7Z" />
    </svg>
  );
}

function TikTokMark() {
  return (
    <svg className="login-oauth-icon" width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M19.59 6.69a4.83 4.83 0 0 1-3.77-4.25V2h-3.45v13.67a2.89 2.89 0 0 1-5.2 1.74 2.89 2.89 0 0 1 2.31-4.64 2.93 2.93 0 0 1 .88.13V9.4a6.84 6.84 0 0 0-1-.05A6.33 6.33 0 0 0 5 20.1a6.34 6.34 0 0 0 10.86-4.43v-7a8.16 8.16 0 0 0 4.77 1.52v-3.4a4.85 4.85 0 0 1-1-.1Z" />
    </svg>
  );
}

export default function LoginPage() {
  const [tiktokLinkPending] = useState(() => new URLSearchParams(window.location.search).get('auth') === 'tiktok_verify_email');
  const [email, setEmail] = useState('');
  const [emailChallenge, setEmailChallenge] = useState(null);
  const [emailCode, setEmailCode] = useState('');
  const [resendSeconds, setResendSeconds] = useState(readEmailCodeCooldownSeconds);
  const [notice, setNotice] = useState(() => {
    const authState = new URLSearchParams(window.location.search).get('auth');
    if (authState === 'tiktok_cancelled') return 'TikTok sign-in was cancelled.';
    if (authState === 'tiktok_not_configured') return 'TikTok sign-in is not configured yet. Add the TikTok Login Kit credentials to the Worker.';
    if (authState === 'tiktok_rate_limited') return 'Too many TikTok sign-in attempts. Please wait and try again.';
    if (authState === 'tiktok_state_error') return 'TikTok sign-in could not be verified. Please start again.';
    if (authState === 'tiktok_error') return 'TikTok sign-in could not be completed. Please try again.';
    return '';
  });
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [isRequestingCode, setIsRequestingCode] = useState(false);
  const [googleReady, setGoogleReady] = useState(false);
  const googleButtonRef = useRef(null);
  const oauthStackRef = useRef(null);
  const googleButtonInitializedRef = useRef(false);
  const lastRenderedGoogleWidthRef = useRef(0);
  const emailRef = useRef('');
  const emailCodeRequestInFlightRef = useRef(false);
  const { navigate } = useRouter();

  // If the user already has a valid saved session in this browser (and isn't finishing TikTok linking),
  // take them straight into their workspace dashboard; otherwise require sign-in first.
  useEffect(() => {
    if (tiktokLinkPending) return undefined;
    let active = true;
    fetchAuthSession()
      .then((session) => {
        if (active && session?.authenticated && session?.user?.id) {
          navigate('/dashboard', { replace: true });
        }
      })
      .catch(() => {
        // Stay on login form when unauthenticated or offline.
      });
    return () => { active = false; };
  }, [navigate, tiktokLinkPending]);

  function startEmailCodeCooldown(seconds) {
    const duration = Math.max(1, Math.ceil(Number(seconds) || 60));
    try {
      window.localStorage.setItem(EMAIL_CODE_COOLDOWN_KEY, String(Date.now() + duration * 1000));
    } catch { /* Keep the cooldown for this page even when storage is unavailable. */ }
    setResendSeconds(duration);
  }

  useEffect(() => {
    if (!GOOGLE_CLIENT_ID || !googleButtonRef.current) return undefined;
    let cancelled = false;
    let resizeTimer = null;

    const renderGoogleButton = () => {
      if (cancelled || !window.google?.accounts?.id || !googleButtonRef.current) return;
      try {
        if (!googleButtonInitializedRef.current) {
          window.google.accounts.id.initialize({
            client_id: GOOGLE_CLIENT_ID,
            ux_mode: 'popup',
            use_fedcm_for_prompt: false,
            use_fedcm_for_button: false,
            callback: async (credentialResponse) => {
              if (!credentialResponse?.credential) {
                setNotice('Google did not return a sign-in credential. Please try again.');
                return;
              }
              setNotice('');
              setIsSigningIn(true);
              try {
                await signInWithGoogleCredential(credentialResponse.credential);
                navigate('/dashboard');
              } catch (error) {
                setNotice(error?.message || 'Google sign-in could not be completed.');
              } finally {
                setIsSigningIn(false);
              }
            }
          });
          googleButtonInitializedRef.current = true;
        }
        const measuredWidth = Math.floor(
          oauthStackRef.current?.clientWidth ||
          oauthStackRef.current?.getBoundingClientRect().width ||
          360
        );
        const targetWidth = Math.max(200, Math.min(400, measuredWidth));
        if (
          googleButtonInitializedRef.current &&
          Math.abs(lastRenderedGoogleWidthRef.current - targetWidth) < 4 &&
          googleButtonRef.current.childElementCount > 0
        ) {
          return;
        }
        lastRenderedGoogleWidthRef.current = targetWidth;
        googleButtonRef.current.replaceChildren();
        window.google.accounts.id.renderButton(googleButtonRef.current, {
          theme: 'outline',
          size: 'large',
          text: 'continue_with',
          shape: 'rectangular',
          logo_alignment: 'center',
          width: targetWidth
        });
        setGoogleReady(true);
      } catch {
        // Ignore transient GIS re-render errors during rapid viewport resize.
      }
    };

    let resizeObserver = null;
    if (typeof window.ResizeObserver === 'function' && oauthStackRef.current) {
      resizeObserver = new window.ResizeObserver(() => {
        if (!window.google?.accounts?.id) return;
        window.clearTimeout(resizeTimer);
        resizeTimer = window.setTimeout(renderGoogleButton, 260);
      });
      resizeObserver.observe(oauthStackRef.current);
    }
    const existingScript = document.getElementById(GOOGLE_SCRIPT_ID);
    if (window.google?.accounts?.id) {
      renderGoogleButton();
    } else if (existingScript) {
      existingScript.addEventListener('load', renderGoogleButton, { once: true });
    } else {
      const script = document.createElement('script');
      script.id = GOOGLE_SCRIPT_ID;
      script.src = 'https://accounts.google.com/gsi/client';
      script.async = true;
      script.defer = true;
      script.onload = renderGoogleButton;
      script.onerror = () => setNotice('Google sign-in could not load. Check your connection and try again.');
      document.head.appendChild(script);
    }

    return () => {
      cancelled = true;
      window.clearTimeout(resizeTimer);
      resizeObserver?.disconnect();
      lastRenderedGoogleWidthRef.current = 0;
      googleButtonRef.current?.replaceChildren();
    };
  }, [navigate]);

  useEffect(() => {
    if (resendSeconds <= 0) {
      try { window.localStorage.removeItem(EMAIL_CODE_COOLDOWN_KEY); } catch { /* Ignore unavailable storage. */ }
      return undefined;
    }
    const timer = window.setTimeout(() => setResendSeconds((seconds) => Math.max(0, seconds - 1)), 1000);
    return () => window.clearTimeout(timer);
  }, [resendSeconds]);

  function handleGoogleUnavailable() {
    setNotice('Google sign-in needs its Web client ID. Add it to .env and backend/.dev.vars, then restart the local servers.');
  }

  function handleTikTokSignIn() {
    startTikTokSignIn();
  }

  async function handleRequestEmailCode(event) {
    event.preventDefault();
    if (emailCodeRequestInFlightRef.current || resendSeconds > 0) return;
    const normalizedEmail = emailRef.current;
    const gmailError = validateSignInGmail(normalizedEmail);
    if (gmailError) {
      setNotice(gmailError);
      return;
    }

    setNotice('');
    emailCodeRequestInFlightRef.current = true;
    setIsRequestingCode(true);
    try {
      const result = await requestEmailSignInCode(normalizedEmail);
      setEmailChallenge(result);
      setEmailCode('');
      startEmailCodeCooldown(result.resendAfterSeconds);
    } catch (error) {
      if (error?.status === 429) {
        startEmailCodeCooldown(error.retryAfterSeconds);
      }
      setNotice(error?.message || 'Could not send the Gmail sign-in code.');
    } finally {
      emailCodeRequestInFlightRef.current = false;
      setIsRequestingCode(false);
    }
  }

  async function handleVerifyEmailCode(event) {
    event.preventDefault();
    if (!emailChallenge?.challengeId || !/^\d{6}$/.test(emailCode)) {
      setNotice('Enter the six-digit code sent to your Gmail inbox.');
      return;
    }

    setNotice('');
    setIsSigningIn(true);
    try {
      await verifyEmailSignInCode({
        email: emailRef.current,
        challengeId: emailChallenge.challengeId,
        code: emailCode
      });
      navigate('/dashboard');
    } catch (error) {
      setNotice(error?.message || 'Gmail sign-in could not be completed.');
    } finally {
      setIsSigningIn(false);
    }
  }

  function handleEditEmail() {
    setEmailChallenge(null);
    setEmailCode('');
    setNotice('');
  }

  async function handleResendEmailCode() {
    if (resendSeconds > 0 || isRequestingCode) return;
    await handleRequestEmailCode({ preventDefault() {} });
  }

  return (
    <main className="login-page login-page--reference">
      <div className="login-page__ambient" aria-hidden="true" />

      <header className="login-page__topbar">
        <Link className="login-page__back" to="/">
          <ArrowLeft size={14} />
          <span>Back to site</span>
        </Link>
      </header>

      <div className="login-layout">
        <section className="login-card login-card--reference" aria-labelledby="login-title">
          <div className="login-card__glow" aria-hidden="true" />
          <NewYearGreeting />

          <Link className="login-card__brand" to="/" aria-label="TesterScan home">
            <span className="login-card__brand-emblem">
              <img src="/assets/logo-icon.svg" alt="" />
            </span>
            <span className="login-card__brand-name">TesterScan</span>
          </Link>

          <h1 id="login-title">Your web trust, verified.</h1>
          <p className="login-card__description">
            {emailChallenge
              ? `Enter the six-digit code sent to ${emailChallenge.email}.`
              : tiktokLinkPending
                ? 'Verify your Gmail once to finish linking your TikTok sign-in.'
                : 'Welcome back, sign in to your workspace.'}
          </p>

          {!emailChallenge ? (
            <>
              {!tiktokLinkPending && <>
                <div className="login-card__oauth-stack" ref={oauthStackRef}>
                  <div className={`login-card__google-wrap${isSigningIn ? ' is-loading' : ''}${googleReady ? ' is-ready' : ''}`}>
                    {GOOGLE_CLIENT_ID ? (
                      <>
                        <div
                          className={`login-card__google-host${googleReady ? ' is-ready' : ''}`}
                          ref={googleButtonRef}
                          aria-busy={isSigningIn}
                        />
                        {!googleReady && (
                          <div className="login-card__google-placeholder" role="status">
                            <GoogleMark />
                            <span>Loading Google sign-in…</span>
                          </div>
                        )}
                        {isSigningIn && (
                          <div className="login-card__google-signing" role="status">
                            <span>Signing in with Google…</span>
                          </div>
                        )}
                      </>
                    ) : (
                      <button className="login-card__google" type="button" onClick={handleGoogleUnavailable}>
                        <GoogleMark />
                        <span>Continue with Google</span>
                      </button>
                    )}
                  </div>

                  <button className="login-card__tiktok" type="button" onClick={handleTikTokSignIn}>
                    <TikTokMark />
                    <span>Continue with TikTok</span>
                  </button>
                </div>

                <div className="login-card__divider"><span>OR</span></div>
              </>}

              <form className="login-card__form" onSubmit={handleRequestEmailCode}>
                <label htmlFor="login-email">{tiktokLinkPending ? 'GMAIL ADDRESS' : 'EMAIL'}</label>
                <div className="login-card__input-wrap">
                  <Mail size={15} aria-hidden="true" />
                  <input
                    id="login-email"
                    type="email"
                    autoComplete="email"
                    placeholder="you@gmail.com"
                    value={email}
                    onChange={(event) => {
                      const value = event.target.value;
                      emailRef.current = value.trim().toLowerCase();
                      setEmail(value);
                      setNotice('');
                    }}
                    required
                  />
                </div>
                <button className="login-card__submit" type="submit" disabled={isRequestingCode || resendSeconds > 0}>
                  <span>
                    {isRequestingCode
                      ? 'Sending code…'
                      : resendSeconds > 0
                        ? `Try again in ${formatCooldown(resendSeconds)}`
                        : tiktokLinkPending
                          ? 'Send verification code'
                          : 'Continue with email'}
                  </span>
                  {!isRequestingCode && resendSeconds <= 0 && <ArrowRight size={15} aria-hidden="true" />}
                </button>
              </form>
            </>
          ) : (
            <>
              <div className="login-card__code-sent" role="status">
                <LockKeyhole size={16} />
                <span>We sent a one-time code to <b>{emailChallenge.email}</b>.</span>
              </div>
              <form className="login-card__form" onSubmit={handleVerifyEmailCode}>
                <label htmlFor="login-email-code">6-DIGIT CODE</label>
                <input
                  className="login-card__otp-input"
                  id="login-email-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  placeholder="000000"
                  value={emailCode}
                  onChange={(event) => {
                    setEmailCode(event.target.value.replace(/\D/g, '').slice(0, 6));
                    setNotice('');
                  }}
                  required
                />
                <p className="login-card__code-status">Expires in 10 minutes · single use</p>
                <button className="login-card__submit" type="submit" disabled={isSigningIn || emailCode.length !== 6}>
                  <span>{isSigningIn ? 'Verifying…' : tiktokLinkPending ? 'Verify and finish TikTok sign-in' : 'Verify and continue'}</span>
                  {!isSigningIn && <ArrowRight size={15} aria-hidden="true" />}
                </button>
                <div className="login-card__code-actions">
                  <button type="button" onClick={handleEditEmail}>Edit email</button>
                  <button type="button" onClick={handleResendEmailCode} disabled={resendSeconds > 0 || isRequestingCode}>
                    {resendSeconds > 0 ? `Resend in ${formatCooldown(resendSeconds)}` : (isRequestingCode ? 'Sending…' : 'Resend code')}
                  </button>
                </div>
              </form>
            </>
          )}

          {notice && <p className="login-card__notice" role="status" aria-live="polite">{notice}</p>}

          <div className="login-card__reference-footer">
            <ShieldCheck size={13} aria-hidden="true" />
            <span>HTTPS &amp; DNS checks</span>
            <i aria-hidden="true">·</i>
            <span>Authorized targets only</span>
          </div>
        </section>
      </div>
    </main>
  );
}
