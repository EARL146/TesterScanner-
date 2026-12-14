import React, { useEffect, useRef, useState } from 'react';
import { CheckCircle, Eye, Shield } from 'lucide-react';
import { fetchHeroStats, recordHeroVisit } from '../services/securityApi';

const ANIMATION_DURATION_MS = 1150;
const INTRO_SETTLE_DELAY_MS = 140;
const LIVE_REFRESH_MS = 15_000;

function formatCount(value) {
  return Math.round(Math.max(0, Number(value) || 0)).toLocaleString('en-US');
}

function AnimatedMetricValue({ target, ready }) {
  const [display, setDisplay] = useState(0);
  const [tickKey, setTickKey] = useState(0);
  const previousRef = useRef(0);

  useEffect(() => {
    if (!ready) {
      setDisplay(0);
      previousRef.current = 0;
      return undefined;
    }

    const from = previousRef.current;
    const to = Math.max(0, Math.round(Number(target) || 0));

    if (to === from) {
      setDisplay(to);
      return undefined;
    }

    const prefersReducedMotion = typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches;
    if (prefersReducedMotion || typeof window.requestAnimationFrame !== 'function') {
      previousRef.current = to;
      setDisplay(to);
      return undefined;
    }

    let rafId = 0;
    const delta = to - from;
    // Give small increments (e.g. 0 -> 1) a noticeable beat before rolling in cleanly.
    const duration = Math.abs(delta) <= 5 ? 650 : ANIMATION_DURATION_MS;
    const delayTimer = window.setTimeout(() => {
      const startTime = performance.now();

      const tick = (now) => {
        const progress = Math.min(1, (now - startTime) / duration);
        const eased = 1 - Math.pow(1 - progress, 3);
        const nextVal = Math.abs(delta) <= 5
          ? (progress < 0.45 ? from : Math.round(from + delta * ((progress - 0.45) / 0.55)))
          : Math.round(from + delta * eased);

        setDisplay((prev) => {
          if (prev !== nextVal) setTickKey((k) => k + 1);
          return nextVal;
        });

        if (progress < 1) {
          rafId = window.requestAnimationFrame(tick);
        } else {
          previousRef.current = to;
          setDisplay(to);
        }
      };

      rafId = window.requestAnimationFrame(tick);
    }, from === 0 ? INTRO_SETTLE_DELAY_MS : 0);

    return () => {
      window.clearTimeout(delayTimer);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [target, ready]);

  return (
    <strong
      key={tickKey}
      className={`hero-metrics__value${tickKey > 0 ? ' hero-metrics__value--tick' : ''}`}
    >
      {formatCount(display)}
    </strong>
  );
}

export default function HeroMetricsBar({ ready = true }) {
  const [targets, setTargets] = useState({ visitors: 0, domainsScanned: 0 });

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    const applyStats = (stats) => {
      if (!active || !stats) return;
      setTargets({
        visitors: Math.max(0, Number(stats.visitors || 0)),
        domainsScanned: Math.max(0, Number(stats.domainsScanned || 0))
      });
    };

    recordHeroVisit({ signal: controller.signal })
      .then(applyStats)
      .catch(() => {
        fetchHeroStats({ signal: controller.signal }).then(applyStats).catch(() => {});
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
        <AnimatedMetricValue target={targets.visitors} ready={ready} />
        <span className="hero-metrics__label">Visitors</span>
      </div>
      <span className="hero-metrics__sep" aria-hidden="true" />
      <div className="hero-metrics__item">
        <Shield size={14} strokeWidth={1.75} aria-hidden="true" />
        <AnimatedMetricValue target={targets.domainsScanned} ready={ready} />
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
