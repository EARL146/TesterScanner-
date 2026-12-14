import React, { useEffect, useRef, useState } from 'react';
import { CheckCircle, Eye, Shield } from 'lucide-react';
import { fetchHeroStats, recordHeroVisit } from '../services/securityApi';

const LIVE_REFRESH_MS = 15_000;
const REEL_DIGITS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

function formatCount(value) {
  return Math.round(Math.max(0, Number(value) || 0)).toLocaleString('en-US');
}

function OdometerDigit({ digit, spinCycle, delayMs, durationMs, reducedMotion }) {
  const numeric = Number(digit);
  const [slotIndex, setSlotIndex] = useState(reducedMotion ? numeric : 0);
  const hasSpunRef = useRef(false);

  useEffect(() => {
    if (reducedMotion) {
      setSlotIndex(numeric);
      return undefined;
    }

    if (!spinCycle) {
      setSlotIndex(0);
      hasSpunRef.current = false;
      return undefined;
    }

    const timer = window.setTimeout(() => {
      // Keep landed digits in the second 0-9 decade (10..19) so initial reveal does a full
      // smooth odometer spin even for small real counts (1, 2) and live updates roll cleanly upward.
      const targetIndex = 10 + numeric;
      hasSpunRef.current = true;
      setSlotIndex(targetIndex);
    }, delayMs);

    return () => window.clearTimeout(timer);
  }, [numeric, spinCycle, delayMs, reducedMotion]);

  return (
    <span className="hero-odometer__slot" aria-hidden="true">
      <span
        className="hero-odometer__reel"
        style={{
          transform: `translate3d(0, -${slotIndex * 5}%, 0)`,
          transitionDuration: reducedMotion ? '0ms' : `${durationMs}ms`
        }}
      >
        {REEL_DIGITS.map((num, idx) => (
          <span key={idx} className="hero-odometer__digit">{num}</span>
        ))}
      </span>
    </span>
  );
}

function AnimatedMetricValue({ target, ready, loaded, staggerMs = 0 }) {
  const safeTarget = Math.max(0, Math.round(Number(target) || 0));
  const [spinCycle, setSpinCycle] = useState(0);
  const [settled, setSettled] = useState(false);

  const reducedMotion = typeof window !== 'undefined' &&
    Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches);

  useEffect(() => {
    if (!ready || !loaded) {
      setSpinCycle(0);
      setSettled(false);
      return undefined;
    }

    let settleTimer = 0;
    const raf = window.requestAnimationFrame(() => {
      setSpinCycle((c) => c + 1);
      settleTimer = window.setTimeout(() => setSettled(true), staggerMs + 1350);
    });

    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(settleTimer);
    };
  }, [ready, loaded, safeTarget, staggerMs]);

  const formatted = formatCount(safeTarget);
  const chars = formatted.split('');

  return (
    <strong
      className={`hero-metrics__value hero-odometer${settled ? ' is-settled' : ''}`}
      aria-label={formatted}
    >
      {chars.map((char, idx) => {
        if (!/^\d$/.test(char)) {
          return <span key={`sep-${idx}`} className="hero-odometer__sep" aria-hidden="true">{char}</span>;
        }
        return (
          <OdometerDigit
            key={`d-${chars.length - idx}`}
            digit={char}
            spinCycle={spinCycle}
            delayMs={staggerMs + idx * 75}
            durationMs={1150 + idx * 120}
            reducedMotion={reducedMotion}
          />
        );
      })}
    </strong>
  );
}

export default function HeroMetricsBar({ ready = true }) {
  const [targets, setTargets] = useState({ visitors: 0, domainsScanned: 0 });
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    const applyStats = (stats) => {
      if (!active || !stats) return;
      setTargets({
        visitors: Math.max(0, Number(stats.visitors || 0)),
        domainsScanned: Math.max(0, Number(stats.domainsScanned || 0))
      });
      setLoaded(true);
    };

    recordHeroVisit({ signal: controller.signal })
      .then(applyStats)
      .catch(() => {
        fetchHeroStats({ signal: controller.signal })
          .then(applyStats)
          .catch(() => { if (active) setLoaded(true); });
      });

    const refresh = () => {
      if (document.visibilityState === 'hidden') return;
      fetchHeroStats().then(applyStats).catch(() => {});
    };

    const intervalId = window.setInterval(refresh, LIVE_REFRESH_MS);
    window.addEventListener('focus', refresh);
    document.addEventListener('visibilitychange', refresh);

    return () => {
      active = false;
      controller.abort();
      window.clearInterval(intervalId);
      window.removeEventListener('focus', refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, []);

  return (
    <div className="hero-metrics" aria-label="TesterScan platform metrics">
      <div className="hero-metrics__item">
        <Eye size={14} strokeWidth={1.75} aria-hidden="true" />
        <AnimatedMetricValue target={targets.visitors} ready={ready} loaded={loaded} staggerMs={160} />
        <span className="hero-metrics__label">Visitors</span>
      </div>
      <span className="hero-metrics__sep" aria-hidden="true" />
      <div className="hero-metrics__item">
        <Shield size={14} strokeWidth={1.75} aria-hidden="true" />
        <AnimatedMetricValue target={targets.domainsScanned} ready={ready} loaded={loaded} staggerMs={340} />
        <span className="hero-metrics__label">Domains Scanned</span>
      </div>
      <span className="hero-metrics__sep" aria-hidden="true" />
      <div className="hero-metrics__item">
        <CheckCircle size={14} strokeWidth={1.75} aria-hidden="true" />
        <strong className="hero-metrics__value">99%</strong>
        <span className="hero-metrics__label">Passive Checks</span>
      </div>
    </div>
  );
}
