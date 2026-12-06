import React from 'react';

export default function Brand({ compact = false, light = false, onClick }) {
  return (
    <a className={`brand${compact ? ' brand--compact' : ''}${light ? ' brand--light' : ''}`} href="/" onClick={onClick} aria-label="TesterScan home">
      <img className="brand__mark" src="/assets/logo-icon.svg" alt="" />
      <span className="brand__wordmark" aria-hidden="true">
        <span>Tester</span><span>Scan</span>
      </span>
    </a>
  );
}
