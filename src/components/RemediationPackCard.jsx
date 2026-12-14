import React, { useMemo, useState } from 'react';
import { ArrowDownToLine, BadgeCheck, Check, Copy, FileCode2 } from 'lucide-react';
import { fetchPaidAiPrompt, fetchPaidMarkdownReport } from '../services/securityApi';
import { buildRemediationSnippets } from '../services/remediationBuilder';

export default function RemediationPackCard({
  report,
  receipt,
  receiptVerified,
  verifyingReceipt
}) {
  const host = report?.host || '';
  const [activeTab, setActiveTab] = useState('cloudflare');
  const [copied, setCopied] = useState(false);
  const [promptCopied, setPromptCopied] = useState(false);
  const [promptCopyError, setPromptCopyError] = useState('');

  const snippets = useMemo(() => buildRemediationSnippets(report), [report]);
  const tier = String(receipt?.tier || 'pro').toLowerCase() === 'max' ? 'max' : 'pro';
  const currentSnippet = snippets.find((item) => item.id === activeTab) || snippets[0];

  if (verifyingReceipt || !receipt || !receiptVerified) return null;

  const copyCode = async () => {
    try {
      await navigator.clipboard.writeText(currentSnippet.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable.
    }
  };

  const copyAiFixPrompt = async () => {
    setPromptCopyError('');
    try {
      const payload = await fetchPaidAiPrompt({
        report,
        tier,
        orderId: receipt?.orderId,
        orderToken: receipt?.orderToken
      });
      const text = payload.prompt;
      const fallbackCopy = () => {
        const field = document.createElement('textarea');
        field.value = text;
        field.setAttribute('readonly', '');
        field.style.position = 'fixed';
        field.style.left = '-9999px';
        document.body.appendChild(field);
        let didCopy = false;
        try {
          field.select();
          didCopy = document.execCommand('copy');
        } finally {
          field.remove();
        }
        if (!didCopy) throw new Error('Clipboard access is unavailable.');
      };

      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(text);
        } catch {
          fallbackCopy();
        }
      } else {
        fallbackCopy();
      }
      setPromptCopied(true);
      window.setTimeout(() => setPromptCopied(false), 2200);
    } catch (error) {
      setPromptCopyError(error instanceof Error ? error.message : 'Could not copy the prompt. Try again or open TesterScan over HTTPS.');
    }
  };

  const downloadBundle = async () => {
    if (!receipt || !receiptVerified) return;
    setPromptCopyError('');
    try {
      const payload = await fetchPaidMarkdownReport({
        report,
        tier,
        orderId: receipt?.orderId,
        orderToken: receipt?.orderToken
      });
      const blob = new Blob([payload.markdown], { type: 'text/markdown; charset=utf-8' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = payload.filename || `testerscan-${tier}-${host}.md`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
    } catch (error) {
      setPromptCopyError(error instanceof Error ? error.message : 'Could not export the remediation report.');
    }
  };

  return (
      <section className="content-card remediation-card remediation-card--unlocked">
        <div className="remediation-card__header">
          <div>
            <span className="section-kicker">PRO REMEDIATION PACK · UNLOCKED</span>
            <h2>Platform-specific configuration fixes for {host}</h2>
            <p>
              Findings-specific templates generated from this report’s HTTPS, header, and DNS observations, with frontend scan findings included when available. Review all recommendations before applying to production.
            </p>
          </div>
          <div className="remediation-card__unlocked-actions">
            <span className="remediation-unlocked-pill"><BadgeCheck size={14} />{receipt.subscriptionId ? `${String(receipt.tier || 'pro').toUpperCase()} · Monthly active` : `One-time Max · #${String(receipt.orderId || '').slice(0, 10)}`}</span>
            <button type="button" className="button button--secondary button--small" onClick={copyAiFixPrompt}>
              {promptCopied ? <><Check size={14} /> AI fix prompt copied</> : <><Copy size={14} /> Copy AI fix prompt</>}
            </button>
            <button type="button" className="button button--secondary button--small" onClick={downloadBundle}>
              <ArrowDownToLine size={14} /> Download full remediation report (.md)
            </button>
            <small className="remediation-ai-prompt-note">Copies the assessment, all five platform configs{report?.secretScan ? ', and saved scan findings with masked evidence' : ''}. Raw credential values are excluded.</small>
          </div>
        </div>

        {promptCopyError && <div className="form-error remediation-error" role="alert">{promptCopyError}</div>}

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
