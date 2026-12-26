import { CHRISTMAS_CAMPAIGN_YEAR, christmasSeason } from '../../shared/christmas';

const season = christmasSeason();
export const isChristmas = season !== null;
export const christmasOffer = season === CHRISTMAS_CAMPAIGN_YEAR;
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
