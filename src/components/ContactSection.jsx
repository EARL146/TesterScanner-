import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle, ArrowLeft, ArrowUpRight, CheckCircle2, KeyRound,
  Loader2, RefreshCw, Send, ShieldCheck
} from 'lucide-react';
import {
  requestContactOtp, sendContactMessage, verifyContactOtp
} from '../services/securityApi';

const MAX_VERIFY_ATTEMPTS = 5;

function validateGmailAddress(rawEmail) {
  const email = String(rawEmail || '').trim().toLowerCase();
  if (!email || email.length > 254) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }

  const atIndex = email.indexOf('@');
  if (atIndex <= 0 || atIndex !== email.lastIndexOf('@')) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }

  const local = email.slice(0, atIndex);
  if (email.slice(atIndex + 1) !== 'gmail.com') {
    return { valid: false, error: 'Only @gmail.com addresses are supported for contact verification.' };
  }

  const plusIndex = local.indexOf('+');
  const username = plusIndex >= 0 ? local.slice(0, plusIndex) : local;
  const plusTag = plusIndex >= 0 ? local.slice(plusIndex + 1) : '';
  if (username.length < 6 || username.length > 30) {
    return { valid: false, error: 'Real @gmail.com usernames must be between 6 and 30 characters long.' };
  }
  if (
    local.length > 64 ||
    username.startsWith('.') || username.endsWith('.') || username.includes('..') ||
    !/^[a-z0-9.]+$/.test(username) ||
    (plusIndex >= 0 && (!plusTag || plusTag.includes('+') || !/^[a-z0-9._-]+$/.test(plusTag)))
  ) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }
  return { valid: true, error: '' };
}

function formatCountdown(seconds) {
  const safeSeconds = Math.max(0, Number(seconds) || 0);
  const minutes = Math.floor(safeSeconds / 60);
  const remainder = safeSeconds % 60;
  return `${minutes}:${String(remainder).padStart(2, '0')}`;
}

function getFormPayload({ firstName, lastName, email, subject, message }) {
  return {
    fullName: `${firstName.trim()} ${lastName.trim()}`.trim(),
    email: email.trim(),
    subject: subject.trim(),
    message: message.trim()
  };
}

function validateForm({ firstName, lastName, email, subject, message }) {
  const cleanFirstName = firstName.trim();
  const cleanLastName = lastName.trim();
  if (!cleanFirstName || cleanFirstName.length > 50) return 'Enter a first name between 1 and 50 characters.';
  if (!cleanLastName || cleanLastName.length > 50) return 'Enter a last name between 1 and 50 characters.';
  if (`${cleanFirstName} ${cleanLastName}`.trim().length > 100) return 'Your full name must be 100 characters or fewer.';

  const gmail = validateGmailAddress(email);
  if (!gmail.valid) return gmail.error;

  const cleanSubject = subject.trim();
  if (cleanSubject.length < 3 || cleanSubject.length > 150) return 'Subject must be between 3 and 150 characters.';
  const cleanMessage = message.trim();
  if (cleanMessage.length < 10 || cleanMessage.length > 4000) return 'Your message must be between 10 and 4,000 characters.';
  return '';
}

export default function ContactSection() {
  const [firstName, setFirstName] = useState('');
  const [lastName, setLastName] = useState('');
  const [email, setEmail] = useState('');
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [stage, setStage] = useState('editing');
  const [challengeId, setChallengeId] = useState('');
  const [otp, setOtp] = useState('');
  const [verificationToken, setVerificationToken] = useState('');
  const [requestId, setRequestId] = useState('');
  const [expiresRemaining, setExpiresRemaining] = useState(0);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [attemptsRemaining, setAttemptsRemaining] = useState(MAX_VERIFY_ATTEMPTS);
  const [isBusy, setIsBusy] = useState(false);
  const [error, setError] = useState('');

  const gmailCheck = useMemo(() => validateGmailAddress(email), [email]);
  const visibleEmailError = email.trim() && email.includes('@') && !gmailCheck.valid ? gmailCheck.error : '';
  const validationError = useMemo(
    () => validateForm({ firstName, lastName, email, subject, message }),
    [firstName, lastName, email, subject, message]
  );
  const payload = useMemo(
    () => getFormPayload({ firstName, lastName, email, subject, message }),
    [firstName, lastName, email, subject, message]
  );

  useEffect(() => {
    if (resendCooldown <= 0) return undefined;
    const timer = window.setTimeout(() => setResendCooldown((value) => Math.max(0, value - 1)), 1000);
    return () => window.clearTimeout(timer);
  }, [resendCooldown]);

  useEffect(() => {
    if (stage !== 'otp' || expiresRemaining <= 0) return undefined;
    const timer = window.setTimeout(() => setExpiresRemaining((value) => Math.max(0, value - 1)), 1000);
    return () => window.clearTimeout(timer);
  }, [stage, expiresRemaining]);

  async function issueOtp(existingChallengeId = '') {
    if (isBusy) return;
    if (!existingChallengeId && resendCooldown > 0) return;
    if (!existingChallengeId && validationError) {
      setError(validationError);
      return;
    }

    setError('');
    setIsBusy(true);
    try {
      const result = await requestContactOtp({ ...payload, ...(existingChallengeId ? { challengeId: existingChallengeId } : {}) });
      setChallengeId(result.challengeId || existingChallengeId);
      setExpiresRemaining(Number(result.expiresInSeconds) || 300);
      setResendCooldown(Number(result.resendCooldownSeconds) || 60);
      setAttemptsRemaining(MAX_VERIFY_ATTEMPTS);
      setOtp('');
      setVerificationToken('');
      setStage('otp');
    } catch (requestError) {
      setError(requestError?.message || 'Could not request a verification code. Please try again.');
      if (requestError?.retryAfterSeconds) setResendCooldown(Number(requestError.retryAfterSeconds));
    } finally {
      setIsBusy(false);
    }
  }

  async function deliverMessage(token) {
    const result = await sendContactMessage({
      challengeId,
      verificationToken: token,
      ...payload
    });
    setRequestId(result.requestId || challengeId);
    setStage('sent');
    setError('');
  }

  async function handleVerifyAndSend(event) {
    event.preventDefault();
    if (isBusy || otp.length !== 6 || expiresRemaining <= 0 || attemptsRemaining <= 0) return;
    setError('');
    setIsBusy(true);
    try {
      const result = await verifyContactOtp({ challengeId, otp, ...payload });
      const token = result.verificationToken;
      setVerificationToken(token);
      setStage('verified');
      try {
        await deliverMessage(token);
      } catch (sendError) {
        setError(sendError?.message || 'Your email is verified, but the message could not be delivered. Try again.');
      }
    } catch (verifyError) {
      if (Number.isFinite(verifyError?.attemptsRemaining)) setAttemptsRemaining(verifyError.attemptsRemaining);
      setError(verifyError?.message || 'That code could not be verified. Check it and try again.');
    } finally {
      setIsBusy(false);
    }
  }

  async function handleRetrySend() {
    if (isBusy || !verificationToken) return;
    setError('');
    setIsBusy(true);
    try {
      await deliverMessage(verificationToken);
    } catch (sendError) {
      setError(sendError?.message || 'The message could not be delivered. Try again.');
    } finally {
      setIsBusy(false);
    }
  }

  function handleEditMessage() {
    setStage('editing');
    setChallengeId('');
    setOtp('');
    setVerificationToken('');
    setExpiresRemaining(0);
    setAttemptsRemaining(MAX_VERIFY_ATTEMPTS);
    setError('');
  }

  if (stage === 'sent') {
    return (
      <section className="contact-portfolio contact-portfolio--success" aria-live="polite">
        <div className="contact-portfolio__success-icon"><CheckCircle2 size={26} /></div>
        <span className="contact-portfolio__eyebrow">MESSAGE SENT</span>
        <h2>Thanks for getting in touch.</h2>
        <p>Your email was verified and your inquiry was delivered. We’ll reply to <strong>{email}</strong>.</p>
        {requestId && <p className="contact-portfolio__receipt">Reference: <code>{requestId}</code></p>}
      </section>
    );
  }

  if (stage === 'otp') {
    const timerExpired = expiresRemaining <= 0;
    return (
      <section className="contact-portfolio contact-portfolio__otp-state">
        <div className="contact-portfolio__notice" role="status">
          <ShieldCheck size={20} aria-hidden="true" />
          <span>A 6-digit verification code was requested for <strong>{email}</strong>. Check your inbox and spam folder. Enter it below to verify your email and send your message.</span>
        </div>

        <form className="contact-portfolio__otp-form" onSubmit={handleVerifyAndSend}>
          <div className="contact-portfolio__otp-card">
            <label htmlFor="contact-otp">Enter 6-digit verification code</label>
            <input
              id="contact-otp"
              name="otp"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              maxLength={6}
              value={otp}
              onChange={(event) => setOtp(event.target.value.replace(/\D/g, '').slice(0, 6))}
              aria-label="6-digit verification code"
              aria-describedby="contact-otp-help"
              aria-invalid={Boolean(error)}
              autoFocus
              disabled={isBusy || timerExpired || attemptsRemaining <= 0}
            />
            <p id="contact-otp-help">
              {timerExpired ? <span className="contact-portfolio__expired">Code expired.</span> : <>Code expires in <strong>{Math.ceil(expiresRemaining / 60)} minutes</strong>.</>}{' '}
              Limit {MAX_VERIFY_ATTEMPTS} attempts{attemptsRemaining < MAX_VERIFY_ATTEMPTS ? ` · ${attemptsRemaining} remaining` : ''}.
            </p>
          </div>

          {error && <div className="contact-portfolio__error" role="alert"><AlertCircle size={16} />{error}</div>}

          <div className="contact-portfolio__otp-actions">
            <button className="contact-portfolio__edit" type="button" onClick={handleEditMessage} disabled={isBusy}>
              <ArrowLeft size={16} /> Edit message
            </button>
            <button className="contact-portfolio__resend" type="button" onClick={() => issueOtp(challengeId)} disabled={isBusy || resendCooldown > 0}>
              <RefreshCw size={14} /> {resendCooldown > 0 ? `Resend code in ${resendCooldown}s` : 'Resend code'}
            </button>
          </div>

          <div className="contact-portfolio__submit-row">
            <button className="contact-portfolio__primary" type="submit" disabled={isBusy || otp.length !== 6 || timerExpired || attemptsRemaining <= 0}>
              {isBusy ? <Loader2 className="spin" size={16} /> : <ShieldCheck size={16} />}
              {isBusy ? 'Verifying and sending…' : 'Verify & Send Inquiry'}
              {!isBusy && <ArrowUpRight size={16} />}
            </button>
          </div>
        </form>
      </section>
    );
  }

  if (stage === 'verified') {
    return (
      <section className="contact-portfolio contact-portfolio__verified-state">
        <div className="contact-portfolio__verified-notice"><CheckCircle2 size={20} /><span><strong>Email verified.</strong> Your message is ready to send.</span></div>
        {error && <div className="contact-portfolio__error" role="alert"><AlertCircle size={16} />{error}</div>}
        <button className="contact-portfolio__primary" type="button" onClick={handleRetrySend} disabled={isBusy}>
          {isBusy ? <Loader2 className="spin" size={16} /> : <Send size={16} />}
          {isBusy ? 'Sending inquiry…' : 'Send Inquiry'}
          {!isBusy && <ArrowUpRight size={16} />}
        </button>
      </section>
    );
  }

  return (
    <section className="contact-portfolio">
      <form className="contact-portfolio__form" noValidate onSubmit={(event) => { event.preventDefault(); issueOtp(); }}>
        <div className="contact-portfolio__row">
          <div className="contact-portfolio__field">
            <label htmlFor="contact-first-name">First name</label>
            <input id="contact-first-name" name="given-name" type="text" autoComplete="given-name" maxLength={50} value={firstName} onChange={(event) => setFirstName(event.target.value)} aria-invalid={Boolean(error && !firstName.trim())} />
          </div>
          <div className="contact-portfolio__field">
            <label htmlFor="contact-last-name">Last name</label>
            <input id="contact-last-name" name="family-name" type="text" autoComplete="family-name" maxLength={50} value={lastName} onChange={(event) => setLastName(event.target.value)} aria-invalid={Boolean(error && !lastName.trim())} />
          </div>
        </div>

        <div className="contact-portfolio__field">
          <div className="contact-portfolio__email-heading">
            <label htmlFor="contact-email">Email</label>
            {email.trim() && email.includes('@') && !gmailCheck.valid && (
              <span className="contact-portfolio__email-badge">
                <AlertCircle size={13} /> Unverified email
              </span>
            )}
          </div>
          <input
            id="contact-email"
            name="email"
            type="email"
            autoComplete="email"
            inputMode="email"
            maxLength={254}
            placeholder="you@gmail.com"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            aria-invalid={Boolean(visibleEmailError)}
            aria-describedby={visibleEmailError ? 'contact-email-error' : undefined}
          />
          {visibleEmailError && <p className="contact-portfolio__field-error" id="contact-email-error" role="alert">{visibleEmailError}</p>}
        </div>

        <div className="contact-portfolio__field">
          <label htmlFor="contact-subject">Subject</label>
          <input id="contact-subject" name="subject" type="text" maxLength={150} placeholder="What would you like to discuss?" value={subject} onChange={(event) => setSubject(event.target.value)} />
        </div>

        <div className="contact-portfolio__field">
          <label htmlFor="contact-message">Tell me more about your project</label>
          <textarea id="contact-message" name="message" minLength={10} maxLength={4000} placeholder="Share a few details about your question or project…" value={message} onChange={(event) => setMessage(event.target.value)} />
        </div>

        {error && <div className="contact-portfolio__error" role="alert"><AlertCircle size={16} />{error}</div>}
        {resendCooldown > 0 && <p className="contact-portfolio__cooldown">You can request a verification code in {formatCountdown(resendCooldown)}.</p>}

        <div className="contact-portfolio__form-actions">
          <button className="contact-portfolio__primary" type="submit" disabled={isBusy || Boolean(validationError) || resendCooldown > 0}>
            {isBusy ? <Loader2 className="spin" size={16} /> : <KeyRound size={16} />}
            {isBusy ? 'Requesting code…' : 'Send Verification Code'}
            {!isBusy && <ArrowUpRight size={16} />}
          </button>
          <p><ShieldCheck size={15} /> We verify your email with a 6-digit OTP before delivering your message.</p>
        </div>
      </form>
    </section>
  );
}
