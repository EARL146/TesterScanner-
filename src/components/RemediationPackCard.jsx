import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle, ArrowDownToLine, ArrowUpRight, BadgeCheck, Check, Copy, FileCode2, Loader2, Lock, Sparkles
} from 'lucide-react';
import {
  capturePayPalOrder,
  createPayPalOrder,
  fetchPayPalConfig,
  getUnlockedReceipt,
  saveUnlockedReceipt
} from '../services/securityApi';

const RECOMMENDED_HEADERS = [
  {
    key: 'strict-transport-security',
    name: 'Strict-Transport-Security',
    value: 'max-age=31536000; includeSubDomains'
  },
  {
    key: 'content-security-policy',
    name: 'Content-Security-Policy',
    value: "default-src 'self' https:; img-src 'self' https: data:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https:; frame-ancestors 'self'; upgrade-insecure-requests"
  },
  {
    key: 'x-content-type-options',
    name: 'X-Content-Type-Options',
    value: 'nosniff'
  },
  {
    key: 'x-frame-options',
    name: 'X-Frame-Options',
    value: 'SAMEORIGIN'
  },
  {
    key: 'referrer-policy',
    name: 'Referrer-Policy',
    value: 'strict-origin-when-cross-origin'
  },
  {
    key: 'permissions-policy',
    name: 'Permissions-Policy',
    value: 'camera=(), microphone=(), geolocation=(), payment=()'
  }
];

function buildSnippets(report) {
  const host = report?.host || 'your-domain.com';
  const observedMap = new Map(
    (report?.http?.headers || []).map((item) => [item.name.toLowerCase(), item.value])
  );
  const missingHeaders = RECOMMENDED_HEADERS.filter((header) => !observedMap.get(header.key));
  const targetHeaders = missingHeaders.length ? missingHeaders : RECOMMENDED_HEADERS;
  const needsHttpsRedirect = !report?.http?.httpRedirectsToHttps;
  const needsCaa = !(report?.dns?.caa?.length);

  const cloudflareLines = [
    `# Cloudflare Setup for ${host}`,
    needsHttpsRedirect
      ? '1. SSL/TLS -> Edge Certificates -> Enable "Always Use HTTPS"'
      : '1. HTTPS Redirect: Already active',
    '',
    '2. Rules -> Transform Rules -> Modify Response Header -> Set static headers:',
    ...targetHeaders.map((h) => `   ${h.name}: ${h.value}`)
  ];
  if (needsCaa) {
    cloudflareLines.push(
      '',
      `3. DNS -> Records -> Add CAA records for ${host}:`,
      '   Type: CAA | Name: @ | Tag: issue | CA: letsencrypt.org',
      '   Type: CAA | Name: @ | Tag: issue | CA: pki.goog'
    );
  }

  const apacheLines = [
    `# Apache / WordPress (.htaccess) for ${host}`,
    ...(needsHttpsRedirect ? [
      '<IfModule mod_rewrite.c>',
      '  RewriteEngine On',
      '  RewriteCond %{HTTPS} !=on',
      '  RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]',
      '</IfModule>',
      ''
    ] : []),
    '<IfModule mod_headers.c>',
    ...targetHeaders.map((h) => `  Header always set ${h.name} "${h.value.replace(/"/g, '\\"')}"`),
    '</IfModule>'
  ];

  const nginxLines = [
    `# Nginx server block for ${host}`,
    ...(needsHttpsRedirect ? [
      'server {',
      '  listen 80;',
      `  server_name ${host} www.${host};`,
      '  return 301 https://$host$request_uri;',
      '}',
      ''
    ] : []),
    '# Inside your listen 443 ssl server {} block:',
    ...targetHeaders.map((h) => `add_header ${h.name} "${h.value.replace(/"/g, '\\"')}" always;`)
  ];

  const vercelJson = JSON.stringify({
    headers: [
      {
        source: '/(.*)',
        headers: targetHeaders.map((h) => ({ key: h.name, value: h.value }))
      }
    ]
  }, null, 2);

  const netlifyLines = [
    `# Netlify _headers file (place in your public/ folder) for ${host}`,
    '/*',
    ...targetHeaders.map((h) => `  ${h.name}: ${h.value}`)
  ];

  return [
    { id: 'cloudflare', label: 'Cloudflare', filename: `${host}-cloudflare-setup.txt`, code: cloudflareLines.join('\n') },
    { id: 'apache', label: 'Apache / .htaccess', filename: `${host}-htaccess.txt`, code: apacheLines.join('\n') },
    { id: 'nginx', label: 'Nginx', filename: `${host}-nginx.conf`, code: nginxLines.join('\n') },
    { id: 'vercel', label: 'Vercel', filename: 'vercel.json', code: vercelJson },
    { id: 'netlify', label: 'Netlify', filename: '_headers', code: netlifyLines.join('\n') }
  ];
}

export default function RemediationPackCard({ report }) {
  const host = report?.host || '';
  const reportId = report?.id || '';
  const [receipt, setReceipt] = useState(() => getUnlockedReceipt(host));
  const [config, setConfig] = useState({ loaded: false, enabled: false, price: '5.00', currency: 'USD', mode: 'sandbox' });
  const [isProcessing, setIsProcessing] = useState(false);
  const [statusNote, setStatusNote] = useState('');
  const [payError, setPayError] = useState('');
  const [activeTab, setActiveTab] = useState('cloudflare');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setReceipt(getUnlockedReceipt(host));
  }, [host]);

  useEffect(() => {
    let active = true;
    fetchPayPalConfig().then((data) => {
      if (active) setConfig({ loaded: true, ...data });
    });
    return () => { active = false; };
  }, []);

  // Automatically verify and capture when returning from PayPal checkout.
  useEffect(() => {
    if (typeof window === 'undefined' || !host) return;
    const params = new URLSearchParams(window.location.search);
    const paypalStatus = params.get('paypal_status');
    const token = params.get('token');

    if (!paypalStatus && !token) return;

    const cleanPath = window.location.pathname;
    window.history.replaceState(null, '', cleanPath);

    if (paypalStatus === 'cancelled') {
      setPayError('Checkout was cancelled before payment completed.');
      return;
    }

    if (token) {
      setIsProcessing(true);
      setStatusNote('Verifying your PayPal payment…');
      setPayError('');
      capturePayPalOrder(token, host)
        .then((captured) => {
          const nextReceipt = {
            orderId: captured.orderId,
            paidAt: captured.paidAt,
            signature: captured.signature || ''
          };
          saveUnlockedReceipt(host, nextReceipt);
          setReceipt(nextReceipt);
        })
        .catch((err) => {
          setPayError(err instanceof Error ? err.message : 'Could not verify PayPal payment.');
        })
        .finally(() => {
          setIsProcessing(false);
          setStatusNote('');
        });
    }
  }, [host]);

  const startCheckout = async () => {
    setPayError('');
    setIsProcessing(true);
    setStatusNote('Opening secure PayPal checkout…');
    try {
      const origin = window.location.origin;
      const reportPath = `/reports/${encodeURIComponent(reportId)}`;
      const returnUrl = `${origin}/?p=${encodeURIComponent(reportPath)}&paypal_status=approved`;
      const cancelUrl = `${origin}/?p=${encodeURIComponent(reportPath)}&paypal_status=cancelled`;
      const { approveUrl } = await createPayPalOrder({ host, returnUrl, cancelUrl });
      window.location.assign(approveUrl);
    } catch (err) {
      setIsProcessing(false);
      setStatusNote('');
      setPayError(err instanceof Error ? err.message : 'Could not open PayPal checkout.');
    }
  };

  const snippets = useMemo(() => buildSnippets(report), [report]);
  const currentSnippet = snippets.find((item) => item.id === activeTab) || snippets[0];

  if (!config.loaded) return null;
  if (!receipt && !config.enabled && !import.meta.env.DEV) return null;

  const copyCode = async () => {
    try {
      await navigator.clipboard.writeText(currentSnippet.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable.
    }
  };

  const downloadBundle = () => {
    const markdown = [
      `# TesterScanner Pro Remediation Pack — ${host}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      ...snippets.flatMap((item) => [
        `## ${item.label} (${item.filename})`,
        '```',
        item.code,
        '```',
        ''
      ])
    ].join('\n');

    const blob = new Blob([markdown], { type: 'text/markdown' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `testerscan-remediation-${host}.md`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
  };

  if (receipt) {
    return (
      <section className="content-card remediation-card remediation-card--unlocked">
        <div className="remediation-card__header">
          <div>
            <span className="section-kicker">PRO REMEDIATION PACK · UNLOCKED</span>
            <h2>Ready-to-paste fixes for {host}</h2>
            <p>Tailored to the missing headers, redirect, and DNS observations from this scan.</p>
          </div>
          <div className="remediation-card__unlocked-actions">
            <span className="remediation-unlocked-pill"><BadgeCheck size={14} /> Order #{String(receipt.orderId || '').slice(0, 10)}</span>
            <button type="button" className="button button--secondary button--small" onClick={downloadBundle}>
              <ArrowDownToLine size={14} /> Download full bundle (.md)
            </button>
          </div>
        </div>

        <div className="remediation-tabs" role="tablist" aria-label="Server platforms">
          {snippets.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={currentSnippet.id === item.id}
              className={`remediation-tab${currentSnippet.id === item.id ? ' is-active' : ''}`}
              onClick={() => { setActiveTab(item.id); setCopied(false); }}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="remediation-code-wrap">
          <div className="remediation-code-bar">
            <span><FileCode2 size={14} /> {currentSnippet.filename}</span>
            <button type="button" className="remediation-copy-btn" onClick={copyCode}>
              {copied ? <><Check size={13} /> Copied</> : <><Copy size={13} /> Copy snippet</>}
            </button>
          </div>
          <pre className="remediation-code"><code>{currentSnippet.code}</code></pre>
        </div>
      </section>
    );
  }

  return (
    <section className="content-card remediation-card">
      <div className="remediation-card__grid">
        <div className="remediation-card__copy">
          <div className="remediation-card__eyebrow">
            <span className="section-kicker"><Sparkles size={12} /> INSTANT FIX GENERATOR</span>
            <span className="remediation-host-tag">{host}</span>
          </div>
          <h2>Unlock ready-to-paste server fixes</h2>
          <p>
            Skip manual syntax guesswork. Get custom configuration files generated directly from this report’s missing security headers, HTTPS upgrade path, and DNS records.
          </p>

          <div className="remediation-platforms" aria-label="Supported server platforms">
            <span>Cloudflare</span>
            <span>WordPress (.htaccess)</span>
            <span>Nginx</span>
            <span>Vercel</span>
            <span>Netlify</span>
          </div>

          <ul className="remediation-perks">
            <li>
              <span className="remediation-perks__check"><Check size={12} /></span>
              <span className="remediation-perks__text">
                <b> Tailored header & HTTPS configs</b> ready to paste into your server or CDN
              </span>
            </li>
            <li>
              <span className="remediation-perks__check"><Check size={12} /></span>
              <span className="remediation-perks__text">
                <b>Pre-formatted CAA DNS records</b> configured specifically for <code>{host}</code>
              </span>
            </li>
            <li>
              <span className="remediation-perks__check"><Check size={12} /></span>
              <span className="remediation-perks__text">
                <b>1-click Markdown Fix Runbook</b> download ready to share with your team or client
              </span>
            </li>
          </ul>
        </div>

        <div className="remediation-card__checkout">
          <div className="remediation-price-box">
            <div>
              <span className="remediation-price-label">One-time unlock</span>
              <strong className="remediation-price-value">${config.price} <small>{config.currency}</small></strong>
            </div>
            <span className="remediation-lock-badge"><Lock size={13} /> Instant access</span>
          </div>

          <div className="remediation-includes">
            Includes all 5 server templates + DNS records + downloadable <code>.md</code> runbook
          </div>

          {config.enabled ? (
            <>
              <button
                type="button"
                className="button button--primary remediation-pay-btn"
                onClick={startCheckout}
                disabled={isProcessing}
              >
                {isProcessing ? (
                  <><Loader2 size={16} className="spin" /> {statusNote || 'Connecting to PayPal…'}</>
                ) : (
                  <>Unlock with PayPal · ${config.price} <ArrowUpRight size={16} /></>
                )}
              </button>
              <small className="remediation-checkout-note">
                Supports PayPal & Debit/Credit Cards · Unlocks immediately upon return
              </small>
            </>
          ) : (
            <div className="remediation-dev-setup">
              <AlertCircle size={15} />
              <div>
                <b>PayPal API keys not added yet</b>
                <span>Paste <code>PAYPAL_CLIENT_ID</code> and <code>PAYPAL_CLIENT_SECRET</code> inside <code>backend/.dev.vars</code> to activate live PayPal checkout.</span>
              </div>
            </div>
          )}

          {payError && (
            <div className="form-error remediation-error" role="alert">
              <AlertCircle size={15} />
              <span>{payError}</span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
