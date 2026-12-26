import { CHRISTMAS_CAMPAIGN_YEAR, christmasSeason } from '../../shared/christmas.js';

export function christmasOfferActive(env, now = new Date()) {
  return env.CHRISTMAS_OFFER === 'enabled' && christmasSeason(now) === CHRISTMAS_CAMPAIGN_YEAR;
}

export async function withChristmasPass(user, env) {
  if (!user) return user;
  // Closing claims must not revoke a pass already granted for 30 days.
  let pass;
  try {
    pass = await env.DB.prepare(`
      SELECT plan, expires_at AS expiresAt FROM christmas_passes
      WHERE user_id = ? AND expires_at > ? ORDER BY season DESC LIMIT 1
    `).bind(user.id, new Date().toISOString()).first();
  } catch (error) {
    // Keep normal login working during a rolling deployment before migration 0009.
    if (/no such table: (?:main\.)?christmas_passes/i.test(error.message)) return user;
    throw error;
  }
  if (!pass) return user;

  const rank = { free: 0, pro: 1, max: 2 };
  const paidExpiry = user.planExpiresAt?.includes('T')
    ? user.planExpiresAt : user.planExpiresAt?.replace(' ', 'T') + 'Z';
  const preferPaid = rank[user.plan] > rank[pass.plan] ||
    (user.plan === pass.plan && Date.parse(paidExpiry) >= Date.parse(pass.expiresAt));
  const effective = preferPaid ? user : { ...user, plan: pass.plan, planExpiresAt: pass.expiresAt };
  return { ...effective, christmasExpiresAt: pass.expiresAt };
}
