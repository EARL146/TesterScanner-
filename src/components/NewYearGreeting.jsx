import React from 'react';
import { Sparkles } from 'lucide-react';
import { newYear } from '../lib/christmas';

function NightSky({ side }) {
  return (
    <span className={`new-year__sky new-year__sky--${side}`} aria-hidden="true">
      <i className="new-year__burst" />
      <i className="new-year__burst new-year__burst--small" />
    </span>
  );
}

export default function NewYearGreeting({ compact = false }) {
  if (!newYear) return null;
  if (compact) {
    return <span className="new-year-mini"><Sparkles size={15} aria-hidden="true" />Happy New Year {newYear}</span>;
  }
  return (
    <div className="new-year">
      <NightSky side="left" />
      <div className="new-year__message">
        <span>Happy New Year</span>
        <strong>{newYear}</strong>
      </div>
      <NightSky side="right" />
    </div>
  );
}
