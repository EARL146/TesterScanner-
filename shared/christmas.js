// Decorations return each December. The free campaign is for Christmas 2026 only.
export const CHRISTMAS_CAMPAIGN_YEAR = 2026;
export const PASS_DAYS = 30;

export function christmasSeason(now = new Date()) {
  const manila = new Date(now.getTime() + 8 * 60 * 60 * 1000);
  return manila.getUTCMonth() === 11 ? manila.getUTCFullYear() : null;
}
