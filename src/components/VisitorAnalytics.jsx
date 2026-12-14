import React, { useEffect, useState } from 'react';
import { BarChart3, Eye, Users } from 'lucide-react';
import { fetchVisitorAnalytics } from '../services/securityApi';

function formatCount(value) {
  return new Intl.NumberFormat().format(Number(value) || 0);
}

function formatDay(value) {
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isNaN(date.getTime())
    ? value
    : new Intl.DateTimeFormat('en-PH', { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC' }).format(date);
}

export default function VisitorAnalytics() {
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    fetchVisitorAnalytics(7)
      .then((result) => {
        if (active) setAnalytics(result);
      })
      .catch((cause) => {
        if (active) setError(cause?.message || 'Could not load visitor analytics.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, []);

  const totals = analytics?.totals || { uniqueVisitors: 0, pageViews: 0 };
  return <section className="content-card visitor-analytics" aria-labelledby="visitor-analytics-title">
    <div className="content-card__header visitor-analytics__header">
      <div><span className="section-kicker">ADMIN · SITE TRAFFIC</span><h2 id="visitor-analytics-title">Visitor activity</h2><p>Approximate unique browsers and page opens for the last 7 days.</p></div>
      <span className="visitor-analytics__range"><BarChart3 size={15} /> Last 7 days</span>
    </div>

    {error && <p className="visitor-analytics__error" role="alert">{error}</p>}

    <div className="visitor-analytics__metrics" aria-live="polite">
      <article className="visitor-analytics__metric">
        <span><Users size={16} /> Unique visitors</span>
        <b>{loading ? '—' : formatCount(totals.uniqueVisitors)}</b>
        <small>Different browsers seen in this range</small>
      </article>
      <article className="visitor-analytics__metric">
        <span><Eye size={16} /> Page views</span>
        <b>{loading ? '—' : formatCount(totals.pageViews)}</b>
        <small>Each page open or refresh</small>
      </article>
    </div>

    <div className="visitor-analytics__details">
      <section>
        <h3>Daily activity</h3>
        <div className="visitor-analytics__table-wrap">
          <table className="visitor-analytics__table">
            <thead><tr><th>Day (UTC)</th><th>Visitors</th><th>Page views</th></tr></thead>
            <tbody>
              {(analytics?.daily || []).map((row) => <tr key={row.date}><td>{formatDay(row.date)}</td><td>{formatCount(row.uniqueVisitors)}</td><td>{formatCount(row.pageViews)}</td></tr>)}
              {!loading && !error && !analytics?.daily?.length && <tr><td colSpan="3">No visits recorded yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
      <section>
        <h3>Top pages</h3>
        <ul className="visitor-analytics__pages">
          {(analytics?.pages || []).map((page) => <li key={page.path}><code>{page.path}</code><b>{formatCount(page.pageViews)}</b></li>)}
          {!loading && !error && !analytics?.pages?.length && <li className="visitor-analytics__empty">No pages recorded yet.</li>}
        </ul>
      </section>
    </div>
    <p className="visitor-analytics__privacy">Counts start when analytics is enabled. Visitor totals are approximate and based on a first-party browser cookie.</p>
  </section>;
}
