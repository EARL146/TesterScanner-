import React, { useCallback, useEffect, useRef, useState } from 'react';
import { christmasOffer } from '../lib/christmas';
import { ChristmasClaimDialog } from './ChristmasOffer';
import {
  AlertCircle, ArrowRight, Check, CheckCircle2, Copy, Loader2, Mail, QrCode, RefreshCw, ShieldCheck, X
} from 'lucide-react';
import {
  claimQrReference,
  createQrPaymentOrder,
  fetchQrOrderStatus
} from '../services/securityApi';

const PLAN_DETAILS = {
  pro: {
    name: 'Pro',
    basePhp: 58,
    usdApprox: '$1',
    summary: '5 platform server configs, CAA/CSP guidance, Markdown report & AI fix prompt (30 days).'
  },
  max: {
    name: 'Max',
    basePhp: 290,
    usdApprox: '$5',
    summary: 'Everything in Pro, plus passive frontend JS bundle, API route & secret exposure scan (30 days).'
  }
};

async function copyToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.left = '-9999px';
  document.body.appendChild(textarea);
  textarea.select();
  const ok = document.execCommand('copy');
  textarea.remove();
  if (!ok) throw new Error('Clipboard unavailable.');
}

export default function PlanCheckout(props) {
  // An expiring free claim must never turn into an automatic QR order.
  const previousOffer = useRef(christmasOffer);
  const changedWhileOpen = props.open && previousOffer.current !== christmasOffer;
  useEffect(() => {
    if (changedWhileOpen) props.onClose();
    else previousOffer.current = christmasOffer;
  }, [changedWhileOpen, props.onClose, christmasOffer]);
  if (changedWhileOpen) return null;
  if (christmasOffer) return props.open ? <ChristmasClaimDialog {...props} /> : null;
  return <QrCheckoutModal {...props} />;
}

function QrCheckoutModal({
  open,
  plan = 'pro',
  userEmail = '',
  onClose,
  onPaid
}) {
  const planKey = plan === 'max' ? 'max' : 'pro';
  const planInfo = PLAN_DETAILS[planKey];

  const [email, setEmail] = useState(userEmail || '');
  const [order, setOrder] = useState(null);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');
  const [copiedAmount, setCopiedAmount] = useState(false);
  const [qrChannel, setQrChannel] = useState('gcash');
  const [status, setStatus] = useState('idle'); // idle | pending | paid | expired
  const [showClaim, setShowClaim] = useState(false);
  const [referenceNo, setReferenceNo] = useState('');
  const [claiming, setClaiming] = useState(false);
  const [claimError, setClaimError] = useState('');
  const autoCreatedRef = useRef(false);
  const paidHandledRef = useRef(false);

  const startOrder = useCallback(async (targetEmail) => {
    const cleanEmail = String(targetEmail || '').trim().toLowerCase();
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      setError('Enter a valid email address so we can send your receipt and unlock your plan.');
      return;
    }
    setError('');
    setClaimError('');
    setCreating(true);
    setOrder(null);
    setStatus('idle');
    paidHandledRef.current = false;

    try {
      const created = await createQrPaymentOrder({ email: cleanEmail, plan: planKey });
      setOrder(created);
      setStatus('pending');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start QR checkout. Please try again.');
    } finally {
      setCreating(false);
    }
  }, [planKey]);

  // Reset modal state whenever opened or plan changes.
  useEffect(() => {
    if (!open) {
      autoCreatedRef.current = false;
      paidHandledRef.current = false;
      setOrder(null);
      setStatus('idle');
      setError('');
      setClaimError('');
      setReferenceNo('');
      setShowClaim(false);
      setQrChannel('gcash');
      return;
    }

    const initialEmail = String(userEmail || '').trim().toLowerCase();
    setEmail(initialEmail);

    if (initialEmail && !autoCreatedRef.current) {
      autoCreatedRef.current = true;
      void startOrder(initialEmail);
    }
  }, [open, planKey, userEmail, startOrder]);

  // Lock body scroll & Escape key close.
  useEffect(() => {
    if (!open) return undefined;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (event) => {
      if (event.key === 'Escape') onClose?.();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open, onClose]);

  // Poll /api/order-status every 4 seconds while order is pending.
  useEffect(() => {
    if (!open || !order?.orderId || status !== 'pending') return undefined;

    let active = true;
    const poll = async () => {
      try {
        const result = await fetchQrOrderStatus(order.orderId, { orderToken: order.orderToken || '' });
        if (!active) return;
        if (result.status === 'paid' && !paidHandledRef.current) {
          paidHandledRef.current = true;
          setStatus('paid');
          onPaid?.({
            orderId: order.orderId,
            orderToken: order.orderToken || null,
            plan: result.plan || planKey,
            email: order.email || email,
            referenceNo: result.referenceNo || null,
            planExpiresAt: result.planExpiresAt || null
          });
        } else if (result.status === 'expired') {
          setStatus('expired');
        }
      } catch {
        // Keep polling gracefully on transient network blips.
      }
    };

    const intervalId = window.setInterval(poll, 4_000);
    return () => {
      active = false;
      window.clearInterval(intervalId);
    };
  }, [open, order, status, planKey, email, onPaid]);

  if (!open) return null;

  const formattedAmount = order
    ? Number(order.exactAmount).toFixed(2)
    : `${planInfo.basePhp}.00`;
  const activeQrSrc = qrChannel === 'maya'
    ? (order?.mayaQrUrl || '/qr/maya-qr.png')
    : (order?.qrUrl || '/qr/payment-qr.png');

  const handleCopyAmount = async () => {
    try {
      await copyToClipboard(formattedAmount);
      setCopiedAmount(true);
      window.setTimeout(() => setCopiedAmount(false), 1800);
    } catch {
      setError('Could not copy automatically. Please type the exact amount shown.');
    }
  };

  const handleEmailSubmit = (event) => {
    event.preventDefault();
    void startOrder(email);
  };

  const handleClaimSubmit = async (event) => {
    event.preventDefault();
    if (!order?.orderId || claiming) return;
    const cleanRef = referenceNo.trim();
    if (!cleanRef) {
      setClaimError('Enter your GCash or Maya Reference No.');
      return;
    }

    setClaimError('');
    setClaiming(true);
    try {
      const result = await claimQrReference({
        orderId: order.orderId,
        orderToken: order.orderToken || '',
        referenceNo: cleanRef
      });
      if (result.status === 'paid' && !paidHandledRef.current) {
        paidHandledRef.current = true;
        setStatus('paid');
        onPaid?.({
          orderId: order.orderId,
          orderToken: order.orderToken || null,
          plan: result.plan || planKey,
          email: order.email || email,
          referenceNo: result.referenceNo || cleanRef,
          planExpiresAt: result.planExpiresAt || null
        });
      }
    } catch (err) {
      setClaimError(err instanceof Error ? err.message : 'Reference number could not be verified.');
    } finally {
      setClaiming(false);
    }
  };

  return (
    <div
      className="qr-modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose?.();
      }}
    >
      <section
        className="qr-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="qr-modal-title"
      >
        <header className="qr-modal__header">
          <div>
            <span className="qr-modal__eyebrow"><QrCode size={12} aria-hidden="true" /> QR PH · GCASH / MAYA CHECKOUT</span>
            <h2 id="qr-modal-title">Unlock TesterScan {planInfo.name}</h2>
            <p>{planInfo.summary}</p>
          </div>
          <button type="button" className="qr-modal__close" aria-label="Close checkout" onClick={onClose}>
            <X size={18} />
          </button>
        </header>

        {!order ? (
          <form className="qr-modal__email-form" onSubmit={handleEmailSubmit} noValidate>
            <div className="qr-modal__plan-pill">
              <span>{planInfo.name} · 30 days</span>
              <strong>₱{planInfo.basePhp} <small>({planInfo.usdApprox} USD)</small></strong>
            </div>

            <label className="qr-modal__label" htmlFor="qr-checkout-email">
              Email address for receipt &amp; plan unlock
            </label>
            <div className="qr-modal__input-wrap">
              <Mail size={15} aria-hidden="true" />
              <input
                id="qr-checkout-email"
                type="email"
                inputMode="email"
                autoComplete="email"
                placeholder="you@gmail.com"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                disabled={creating}
                required
              />
            </div>
            <p className="qr-modal__hint">
              We generate a unique centavo amount (e.g. ₱{planInfo.basePhp}.47) so your payment is verified automatically in seconds.
            </p>

            {error && (
              <div className="qr-modal__error" role="alert">
                <AlertCircle size={15} />
                <span>{error}</span>
              </div>
            )}

            <button type="submit" className="qr-modal__primary-btn" disabled={creating}>
              {creating
                ? <><Loader2 size={15} className="spin" /> Generating unique QR amount…</>
                : <>Continue to QR payment <ArrowRight size={15} /></>}
            </button>
          </form>
        ) : (
          <div className="qr-modal__payment">
            <div className="qr-modal__body-grid">
              <div className="qr-modal__qr-column">
                <div className="qr-modal__channel-tabs" role="tablist" aria-label="Payment QR wallet">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={qrChannel === 'gcash'}
                    className={qrChannel === 'gcash' ? 'is-active' : ''}
                    onClick={() => setQrChannel('gcash')}
                  >
                    GCash / QR Ph
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={qrChannel === 'maya'}
                    className={qrChannel === 'maya' ? 'is-active' : ''}
                    onClick={() => setQrChannel('maya')}
                  >
                    Maya QR
                  </button>
                </div>
                <div className="qr-modal__qr-frame">
                  <img
                    src={activeQrSrc}
                    alt={qrChannel === 'maya' ? 'Maya InstaPay QR code for TesterScan payment' : 'GCash QR Ph payment code for TesterScan'}
                  />
                </div>
                <span className="qr-modal__qr-caption">Scan with GCash, Maya, or any QR Ph bank app</span>
              </div>

              <div className="qr-modal__details-column">
                <div className="qr-modal__amount-card">
                  <span className="qr-modal__amount-label">EXACT AMOUNT TO SEND</span>
                  <div className="qr-modal__amount-row">
                    <strong className="qr-modal__amount-value">₱{formattedAmount}</strong>
                    <button type="button" className="qr-modal__copy-btn" onClick={handleCopyAmount}>
                      {copiedAmount ? <><Check size={14} /> Copied</> : <><Copy size={14} /> Copy</>}
                    </button>
                  </div>
                  <p className="qr-modal__amount-warning">
                    Send <b>exact centavos (₱{formattedAmount})</b> so our system confirms your order automatically.
                  </p>
                </div>

                <div className="qr-modal__meta-list">
                  <div><span>Plan</span><b>TesterScan {planInfo.name} · 30 days</b></div>
                  <div><span>Receipt email</span><b>{order.email || email}</b></div>
                  <div><span>Order ID</span><b>#{order.orderId}</b></div>
                </div>

                {status === 'paid' ? (
                  <div className="qr-modal__status qr-modal__status--paid" role="status">
                    <CheckCircle2 size={16} />
                    <span>Payment confirmed! Unlocking TesterScan {planInfo.name}…</span>
                  </div>
                ) : status === 'expired' ? (
                  <div className="qr-modal__status qr-modal__status--expired" role="status">
                    <AlertCircle size={16} />
                    <span>This 30-minute window expired.</span>
                    <button type="button" className="qr-modal__retry-btn" onClick={() => startOrder(order.email || email)}>
                      <RefreshCw size={13} /> New amount
                    </button>
                  </div>
                ) : (
                  <div className="qr-modal__status" role="status" aria-live="polite">
                    <Loader2 size={15} className="spin" />
                    <span>Waiting for GCash / Maya confirmation… checking every 4s</span>
                  </div>
                )}

                <div className="qr-modal__fallback">
                  <button
                    type="button"
                    className="qr-modal__fallback-toggle"
                    aria-expanded={showClaim}
                    onClick={() => { setShowClaim((prev) => !prev); setClaimError(''); }}
                  >
                    Sent wrong centavos? Enter Reference No.
                  </button>

                  {showClaim && (
                    <form className="qr-modal__claim-form" onSubmit={handleClaimSubmit} noValidate>
                      <div className="qr-modal__claim-row">
                        <input
                          type="text"
                          placeholder="e.g. 9012345678901"
                          value={referenceNo}
                          onChange={(event) => setReferenceNo(event.target.value)}
                          disabled={claiming}
                          aria-label="GCash or Maya Reference Number"
                        />
                        <button type="submit" disabled={claiming}>
                          {claiming ? <Loader2 size={14} className="spin" /> : 'Verify'}
                        </button>
                      </div>
                      {claimError && <p className="qr-modal__claim-error" role="alert">{claimError}</p>}
                    </form>
                  )}
                </div>
              </div>
            </div>

            <footer className="qr-modal__footer">
              <ShieldCheck size={14} aria-hidden="true" />
              <span>Automatic verification via SMS receipt matching · Confirmation emailed from noreply@testerscan.me</span>
            </footer>
          </div>
        )}
      </section>
    </div>
  );
}
