import Artwork from './Artwork.jsx';
import React from 'react';
import {
  Activity, ArrowLeft, ArrowRight, Check, ChevronDown, Clock,
  FileText, Gauge, Globe2, Lock, Mail, MoreVertical, Plus, RotateCw,
  Settings, Shield, ShieldCheck, Sparkles, X
} from 'lucide-react';

const SIDEBAR_ITEMS = [
  { id: 'overview', label: 'Overview', icon: Gauge, active: true },
  { id: 'new', label: 'New assessment', icon: Plus, trail: '+' },
  { id: 'history', label: 'Scan history', icon: Activity },
  { id: 'reports', label: 'Reports', icon: FileText, trail: '3' },
  { id: 'insights', label: 'Security insights', icon: ShieldCheck },
  { id: 'upgrade', label: 'Upgrade plan', icon: Sparkles },
  { id: 'contact', label: 'Contact us', icon: Mail },
  { id: 'settings', label: 'Settings', icon: Settings }
];

const STAT_CARDS = [
  { id: 'runs', icon: Activity, label: 'Assessments run', value: '3' },
  { id: 'domains', icon: Globe2, label: 'Websites assessed', value: '3' },
  { id: 'findings', icon: Shield, label: 'Observed findings', value: '7' },
  { id: 'recent', icon: Clock, label: 'Latest check', value: '2m ago' }
];

export default function MacWorkspacePreview() {
  return (
    <section className="workspace-banner" aria-label="TesterScan workspace preview">
      <Artwork
        className="workspace-banner__art"
        src="/assets/testerscan-terminal-banner.webp"
        alt=""
        width="1376"
        height="768"
        decoding="async"
        aria-hidden="true"
      />
      <div className="workspace-banner__shade" aria-hidden="true" />

      <figure
        className="macbook-showcase"
        role="img"
        aria-label="TesterScan Security Overview dashboard inside a macOS browser window"
      >
        <div className="mac-window" aria-hidden="true">
          <div className="mac-window__titlebar">
            <div className="mac-window__lights">
              <span className="mac-window__light mac-window__light--red" />
              <span className="mac-window__light mac-window__light--yellow" />
              <span className="mac-window__light mac-window__light--green" />
            </div>

            <div className="mac-window__tab">
              <img className="mac-window__tab-icon" src="/assets/logo-icon.svg" alt="" />
              <span>Security Overview — TesterScan</span>
              <X size={11} className="mac-window__tab-close" />
            </div>

            <span className="mac-window__tab-add">
              <Plus size={13} />
            </span>
          </div>

          <div className="mac-window__toolbar">
            <div className="mac-window__nav-icons">
              <ArrowLeft size={13} />
              <ArrowRight size={13} />
              <RotateCw size={12} />
            </div>

            <div className="mac-window__omnibar">
              <Lock size={11} />
              <span>testerscan.me/dashboard</span>
            </div>

            <div className="mac-window__end-icons">
              <Globe2 size={13} />
              <MoreVertical size={13} />
            </div>
          </div>

          <div className="mac-window__app">
            <div className="mac-sidebar">
              <div className="mac-sidebar__brand">
                <img src="/assets/logo-icon.svg" alt="" />
                <span>TesterScan</span>
              </div>

              <div className="mac-sidebar__account">
                <span className="mac-sidebar__avatar">T</span>
                <span className="mac-sidebar__account-copy">
                  <b>Personal workspace</b>
                  <small>Local browser</small>
                </span>
                <ChevronDown size={13} />
              </div>

              <span className="mac-sidebar__group">Workspace</span>

              <div className="mac-sidebar__nav">
                {SIDEBAR_ITEMS.map(({ id, label, icon: Icon, active, trail }) => (
                  <div
                    key={id}
                    className={`mac-sidebar__item${active ? ' is-active' : ''}`}
                  >
                    <Icon size={13} strokeWidth={1.8} />
                    <span>{label}</span>
                    {trail && <small>{trail}</small>}
                  </div>
                ))}
              </div>
            </div>

            <div className="mac-main">
              <div className="mac-main__topbar">
                <div className="mac-main__crumb">
                  <span>Workspace</span>
                  <i>/</i>
                  <b>Dashboard</b>
                </div>
                <span className="mac-main__initials">TS</span>
              </div>

              <div className="mac-main__body">
                <div className="mac-assess-card">
                  <div className="mac-assess-card__art">
                    <Artwork
                      src="/assets/testerscan-dashboard-architecture.webp"
                      alt=""
                      width="1024"
                      height="576"
                      decoding="async"
                    />
                  </div>

                  <div className="mac-assess-card__content">
                    <span className="mac-assess-card__kicker">New assessment</span>
                    <div className="mac-assess-card__title">Check a website</div>
                    <p className="mac-assess-card__desc">
                      Review its public HTTPS, security headers, and DNS configuration.
                    </p>

                    <div className="mac-assess-form">
                      <div className="mac-assess-form__label-row">
                        <span className="mac-assess-form__label">Website address</span>
                        <span className="mac-assess-form__hint">Read-only</span>
                      </div>

                      <div className="mac-assess-form__field">
                        <Globe2 size={14} />
                        <span className="mac-assess-form__placeholder">https://your-domain.com</span>
                        <span className="mac-assess-form__submit">
                          <span>Assess website</span>
                          <ArrowRight size={13} />
                        </span>
                      </div>

                      <div className="mac-assess-form__auth">
                        <span className="mac-assess-form__checkbox is-checked">
                          <Check size={10} strokeWidth={3} />
                        </span>
                        <span>I own this website or have explicit permission to assess it.</span>
                      </div>
                    </div>

                    <p className="mac-assess-card__scope">
                      Homepage headers + public DNS records · No crawling, port probes, or exploit tests
                    </p>

                    <div className="mac-assess-card__samples">
                      <span>Try a domain:</span>
                      <span className="mac-assess-card__sample">acme-cloud.io</span>
                      <span className="mac-assess-card__sample">docs.northstar.dev</span>
                    </div>
                  </div>
                </div>

                <div className="mac-stats">
                  {STAT_CARDS.map(({ id, icon: Icon, label, value }) => (
                    <div className="mac-stat-card" key={id}>
                      <span className="mac-stat-card__icon">
                        <Icon size={13} strokeWidth={1.8} />
                      </span>
                      <span className="mac-stat-card__label">{label}</span>
                      <b>{value}</b>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      </figure>
    </section>
  );
}
