import test from 'node:test';
import assert from 'node:assert/strict';
import { calendar } from './christmas.js';

test('Manila holiday decorations have a separate window from the 2026 free pass', () => {
  const at = (instant) => calendar(new Date(instant));
  assert.deepEqual(at('2026-12-30T15:59:59Z'), { isChristmas: true, christmasOffer: true, newYear: null });
  assert.deepEqual(at('2026-12-30T16:00:00Z'), { isChristmas: false, christmasOffer: true, newYear: 2027 });
  assert.deepEqual(at('2026-12-31T16:00:00Z'), { isChristmas: false, christmasOffer: false, newYear: 2027 });
  assert.equal(at('2027-01-07T15:59:59Z').newYear, 2027);
  assert.equal(at('2027-01-07T16:00:00Z').newYear, null);
  assert.deepEqual(at('2027-12-31T12:00:00Z'), { isChristmas: false, christmasOffer: false, newYear: 2028 });
});
