import React, { useEffect, useState } from 'react';

const INTRO_DURATION_MS = 8000;
const EXIT_START_MS = 7350;
const BRAND_LETTERS = ['T', 'e', 's', 't', 'e', 'r', 'S', 'c', 'a', 'n'];

function getPhaseLabel(percent) {
  if (percent < 25) return 'INITIALIZING SHIELD CORE';
  if (percent < 54) return 'CALIBRATING CIRCUIT SIGNALS';
  if (percent < 84) return 'VERIFYING READ-ONLY ENGINE';
  return 'SYSTEM READY';
}

export default function IntroSplash({ onComplete }) {
  const [elapsed, setElapsed] = useState(0);
  const [exiting, setExiting] = useState(false);

  useEffect(() => {
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const startTime = performance.now();
    let rafId = 0;
    let done = false;

    const finish = () => {
      if (done) return;
      done = true;
      window.cancelAnimationFrame(rafId);
      document.body.style.overflow = previousOverflow;
      onComplete();
    };

    const tick = (now) => {
      const current = Math.min(now - startTime, INTRO_DURATION_MS);
      setElapsed(current);
      if (current >= EXIT_START_MS) {
        setExiting(true);
      }
      if (current >= INTRO_DURATION_MS) {
        finish();
        return;
      }
      rafId = window.requestAnimationFrame(tick);
    };

    rafId = window.requestAnimationFrame(tick);

    const fallbackTimer = window.setTimeout(finish, INTRO_DURATION_MS + 120);
    const onKeyDown = (event) => {
      if (event.key === 'Escape') {
        setExiting(true);
        window.setTimeout(finish, 320);
      }
    };
    window.addEventListener('keydown', onKeyDown);

    return () => {
      done = true;
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(fallbackTimer);
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [onComplete]);

  const handleSkip = () => {
    setExiting(true);
    window.setTimeout(onComplete, 320);
  };

  const percent = Math.min(100, Math.round((elapsed / INTRO_DURATION_MS) * 100));
  const remainingSec = Math.max(0, (INTRO_DURATION_MS - elapsed) / 1000).toFixed(1);

  return (
    <div
      className={`intro-splash${exiting ? ' is-exiting' : ''}`}
      role="dialog"
      aria-modal="true"
      aria-label="TesterScan system initialization"
    >
      <div className="intro-splash__grid" aria-hidden="true" />
      <div className="intro-splash__vignette" aria-hidden="true" />
      <div className="intro-splash__orbit intro-splash__orbit--outer" aria-hidden="true" />
      <div className="intro-splash__orbit intro-splash__orbit--inner" aria-hidden="true" />

      <div className="intro-splash__hud intro-splash__hud--tl" aria-hidden="true" />
      <div className="intro-splash__hud intro-splash__hud--tr" aria-hidden="true" />
      <div className="intro-splash__hud intro-splash__hud--bl" aria-hidden="true" />
      <div className="intro-splash__hud intro-splash__hud--br" aria-hidden="true" />

      <div className="intro-splash__center">
        <div className="intro-lockup">
          <div className="intro-shield-wrap">
            <div className="intro-shield-halo" aria-hidden="true" />
            <svg
              className="intro-shield"
              xmlns="http://www.w3.org/2000/svg"
              viewBox="0 0 120 120"
              fill="none"
              aria-hidden="true"
            >
              <defs>
                <clipPath id="intro-shield-clip">
                  <path d="M60 7 101 24v30c0 27-17 47-41 60C36 101 19 81 19 54V24L60 7Z" />
                </clipPath>
                <linearGradient id="intro-scan-grad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0" />
                  <stop offset="50%" stopColor="#FFFFFF" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0" />
                </linearGradient>
                <filter id="intro-glow" x="-25%" y="-25%" width="150%" height="150%">
                  <feGaussianBlur stdDeviation="2.4" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              {/* Faint blueprint ghost outline */}
              <path
                d="M60 7 101 24v30c0 27-17 47-41 60C36 101 19 81 19 54V24L60 7Z"
                stroke="rgba(255, 255, 255, 0.1)"
                strokeWidth="4.5"
                strokeLinejoin="round"
              />

              {/* Clipped internal laser scan sweep */}
              <g clipPath="url(#intro-shield-clip)">
                <g className="intro-shield__scanner">
                  <rect x="14" y="-26" width="92" height="28" fill="url(#intro-scan-grad)" />
                  <line x1="14" y1="-12" x2="106" y2="-12" stroke="rgba(255,255,255,0.85)" strokeWidth="1.4" />
                </g>
              </g>

              {/* Animated main shield perimeter */}
              <path
                className="intro-shield__perimeter"
                d="M60 7 101 24v30c0 27-17 47-41 60C36 101 19 81 19 54V24L60 7Z"
                pathLength="100"
                stroke="#F5F5F3"
                strokeWidth="4.5"
                strokeLinejoin="round"
                filter="url(#intro-glow)"
              />

              {/* Three internal circuit traces */}
              <g stroke="#F5F5F3" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round">
                <path className="intro-shield__trace intro-shield__trace--1" d="m27 63 22-22h11l13-13" pathLength="100" />
                <path className="intro-shield__trace intro-shield__trace--2" d="m33 79 22-22h20l10 0" pathLength="100" />
                <path className="intro-shield__trace intro-shield__trace--3" d="m43 92 17-16h13" pathLength="100" />
              </g>

              {/* Traveling circuit light packets */}
              <g stroke="#FFFFFF" strokeWidth="5.2" strokeLinecap="round" strokeLinejoin="round" filter="url(#intro-glow)">
                <path className="intro-shield__pulse intro-shield__pulse--1" d="m27 63 22-22h11l13-13" pathLength="100" />
                <path className="intro-shield__pulse intro-shield__pulse--2" d="m33 79 22-22h20l10 0" pathLength="100" />
                <path className="intro-shield__pulse intro-shield__pulse--3" d="m43 92 17-16h13" pathLength="100" />
              </g>

              {/* Terminal circuit nodes + sonar rings */}
              <g>
                <circle className="intro-shield__ring intro-shield__ring--1" cx="79" cy="23" r="8" />
                <circle className="intro-shield__ring intro-shield__ring--2" cx="88" cy="57" r="8" />
                <circle className="intro-shield__ring intro-shield__ring--3" cx="81" cy="76" r="8" />

                <circle className="intro-shield__node intro-shield__node--1" cx="79" cy="23" r="8" pathLength="100" stroke="#F5F5F3" strokeWidth="4.5" fill="#070808" />
                <circle className="intro-shield__node intro-shield__node--2" cx="88" cy="57" r="8" pathLength="100" stroke="#F5F5F3" strokeWidth="4.5" fill="#070808" />
                <circle className="intro-shield__node intro-shield__node--3" cx="81" cy="76" r="8" pathLength="100" stroke="#F5F5F3" strokeWidth="4.5" fill="#070808" />
              </g>
            </svg>
          </div>

          <div className="intro-wordmark-wrap">
            <div className="intro-wordmark" aria-label="TesterScan">
              {BRAND_LETTERS.map((char, index) => (
                <span
                  key={`${char}-${index}`}
                  className={`intro-wordmark__char${index >= 6 ? ' intro-wordmark__char--scan' : ''}`}
                  style={{ '--char-index': index }}
                >
                  {char}
                </span>
              ))}
              <span className="intro-wordmark__sheen" aria-hidden="true">TesterScan</span>
            </div>
            <div className="intro-tagline">PUBLIC SECURITY ASSESSMENT</div>
          </div>
        </div>

        <div className="intro-telemetry">
          <div className="intro-telemetry__meta">
            <span className="intro-telemetry__status">
              <i className="intro-telemetry__dot" />
              {getPhaseLabel(percent)}
            </span>
            <span className="intro-telemetry__timer">
              <b>{String(percent).padStart(2, '0')}%</b>
              <span>·</span>
              <span>{remainingSec}s</span>
            </span>
          </div>
          <div className="intro-progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}>
            <div className="intro-progress__fill" style={{ width: `${(elapsed / INTRO_DURATION_MS) * 100}%` }} />
          </div>
        </div>
      </div>

      <button type="button" className="intro-skip" onClick={handleSkip} aria-label="Skip intro animation">
        Skip
      </button>
    </div>
  );
}
