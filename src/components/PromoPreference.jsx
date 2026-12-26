import React, { useEffect, useState } from 'react';
import { promoPreference } from '../services/securityApi';

export default function PromoPreference({ user }) {
  const [enabled, setEnabled] = useState(false);
  const [status, setStatus] = useState('loading');
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let active = true;
    setStatus('loading');
    promoPreference(user.id).then(value => {
      if (!active) return;
      setEnabled(value);
      setStatus('ready');
    }).catch(() => { if (active) setStatus('error'); });
    return () => { active = false; };
  }, [user.id, retry]);

  async function change(event) {
    setStatus('saving');
    try {
      setEnabled(await promoPreference(user.id, event.target.checked));
      setStatus('saved');
    } catch {
      setStatus('error');
    }
  }
  const messages = {
    loading: 'Checking your preference…',
    saving: 'Saving…',
    saved: enabled ? 'Subscribed. Uncheck anytime to unsubscribe.' : 'Unsubscribed from promotional emails.',
    error: 'Could not confirm your preference.',
    ready: enabled ? 'Uncheck anytime to unsubscribe.' : 'Optional. Your plan stays the same either way.'
  };
  return <section className="content-card promo-preference">
    <label>
      <input type="checkbox" checked={enabled} disabled={['loading', 'saving', 'error'].includes(status)} onChange={change} />
      <span>Receive special offers and announcements from TesterScan by email</span>
    </label>
    <div role="status">{messages[status]} {status === 'error' && <button className="subtle-link" onClick={() => setRetry(n => n + 1)}>Retry</button>}</div>
  </section>;
}
