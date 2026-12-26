import React, { useEffect, useRef, useState } from 'react';
import { CHRISTMAS_CAMPAIGN_YEAR, christmasSeason } from '../../shared/christmas';
import '../styles/announcement.css';

const seenKey = 'testerscan.christmasAnnouncement.' + CHRISTMAS_CAMPAIGN_YEAR;
let seenUser = '';

function markSeen(id) {
  seenUser = id;
  try {
    sessionStorage.setItem(seenKey, id);
  } catch {
    // Keep the in-memory flag when browser storage is disabled.
  }
}

export function resetAnnouncement() {
  markSeen('');
}

export default function ChristmasAnnouncement({ userId, plan, onChoose }) {
  const dialog = useRef(null);
  const [visible, setVisible] = useState(() => {
    if (christmasSeason() !== CHRISTMAS_CAMPAIGN_YEAR) return false;
    try {
      return sessionStorage.getItem(seenKey) !== String(userId);
    } catch {
      return seenUser !== String(userId);
    }
  });
  useEffect(() => {
    if (!visible) return;
    const element = dialog.current;
    element.showModal();
    markSeen(String(userId));
    return () => element.close();
  }, [visible, userId]);

  if (!visible) return null;
  const upgrade = plan === 'pro';
  const dismiss = () => setVisible(false);
  return (
    <dialog className="holiday-gift" ref={dialog} aria-labelledby="gift-title" aria-describedby="gift-description" onCancel={dismiss}>
      <button className="gift-close" aria-label="Close Christmas offer" onClick={dismiss}>×</button>
      <img src="/assets/christmas-village.svg" alt="" width="220" height="106" />
      <div className="gift-label">Christmas gift · Until Dec 31</div>
      <h2 id="gift-title">{upgrade ? 'Upgrade to Max for free' : 'Pro or Max, 100% free'}</h2>
      <p id="gift-description">{upgrade ? 'Keep your current expiry date.' : 'Choose one 30-day pass per account.'}<br />No card required. No automatic renewal.</p>
      {(upgrade ? ['Max'] : ['Pro', 'Max']).map(name => (
        <button key={name} className="gift-plan" onClick={() => {
          dismiss();
          onChoose(name.toLowerCase());
        }}>
          Get {name} <del>{name === 'Pro' ? '₱58' : '₱290'}</del> ₱0 <span aria-hidden="true">→</span>
        </button>
      ))}
      <button className="gift-later" onClick={dismiss}>Maybe later</button>
    </dialog>
  );
}
