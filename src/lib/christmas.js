import { CHRISTMAS_CAMPAIGN_YEAR, christmasSeason } from '../../shared/christmas.js';

const HOUR = 60 * 60 * 1000;
const MANILA_OFFSET = 8 * HOUR;

// Decorations change on New Year's Eve. The pass still follows the server's December window.
export function calendar(now) {
  const manila = new Date(now.getTime() + MANILA_OFFSET);
  const month = manila.getUTCMonth();
  const day = manila.getUTCDate();
  const nextYear = month === 11 && day === 31;
  return {
    isChristmas: month === 11 && !nextYear,
    christmasOffer: christmasSeason(now) === CHRISTMAS_CAMPAIGN_YEAR,
    newYear: nextYear ? manila.getUTCFullYear() + 1
      : month === 0 && day <= 7 ? manila.getUTCFullYear() : null
  };
}

export let { isChristmas, christmasOffer, newYear } = calendar(new Date());

// Repaint open tabs at midnight in Manila without reloading a form or scan.
export function watchCalendar(render) {
  let timer;
  function refresh() {
    const now = new Date();
    const next = calendar(now);
    if (isChristmas !== next.isChristmas || christmasOffer !== next.christmasOffer || newYear !== next.newYear) {
      ({ isChristmas, christmasOffer, newYear } = next);
      render();
    }
    clearTimeout(timer);
    const day = 24 * HOUR;
    timer = setTimeout(refresh, day - ((now.getTime() + MANILA_OFFSET) % day));
  }
  refresh();
  document.addEventListener('visibilitychange', refresh);
  return () => {
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', refresh);
  };
}
const planKey = 'testerscan.christmasPlan';
const destinations = ['plans', 'pro', 'max'];

export function selectedChristmasPlan() {
  if (!christmasOffer) return '';
  try {
    const plan = sessionStorage.getItem(planKey);
    return destinations.includes(plan) ? plan : '';
  } catch {
    return '';
  }
}

export function rememberChristmasPlan(plan) {
  try {
    if (destinations.includes(plan)) sessionStorage.setItem(planKey, plan);
    else sessionStorage.removeItem(planKey);
  } catch {
    // The user can still choose a plan after sign-in.
  }
}
