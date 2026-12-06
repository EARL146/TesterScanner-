import React from 'react';
import { ArrowUpRight } from 'lucide-react';

export default function TerminalBanner({ onStart }) {
  return (
    <section className="terminal-banner" aria-label="TesterScan safe assessment preview">
      <img className="terminal-banner__art" src="/assets/testerscan-terminal-banner.webp" alt="" aria-hidden="true" />
      <div className="terminal-banner__shade" aria-hidden="true" />
      <div className="terminal-panel">
        <div className="terminal-panel__top">
          <span className="terminal-panel__dots" aria-hidden="true"><i /><i /><i /></span>
          <span>TESTERSCAN / SAFE CHECK</span>
          <span className="terminal-panel__status"><i /> STANDBY</span>
        </div>
        <div className="terminal-panel__body">
          <p className="terminal-panel__command"><span>$</span> testerscan assess --safe</p>
          <div className="terminal-panel__rows">
            <div><span>TARGET</span><b>AWAITING DOMAIN</b></div>
            <div><span>SCOPE</span><b>HTTPS · HEADERS · DNS</b></div>
            <div><span>STATE</span><b>NO SCAN RUNNING</b></div>
          </div>
          <button className="terminal-panel__action" onClick={onStart}>Open workspace <ArrowUpRight size={14} /></button>
        </div>
      </div>
    </section>
  );
}
