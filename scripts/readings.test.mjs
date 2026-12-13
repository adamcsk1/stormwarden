import assert from 'node:assert/strict';
import {test} from 'node:test';
import {updateAges} from '../internal/app/web/static/readings.js';

const now = Date.parse('2026-01-02T03:04:05Z');

function update(t, samples, countdowns) {
  t.mock.method(Date, 'now', () => now);
  globalThis.document = {querySelectorAll(selector) {
    if (selector === 'time[data-sampled-at]') return samples;
    assert.equal(selector, '[data-recovery-countdown]');
    return countdowns;
  }};
  t.after(() => { delete globalThis.document; });
  updateAges();
}

test('sample ages change units at minute and hour boundaries; stale starts after the threshold', t => {
  const cases = [
    [-1, '0s', false], [59, '59s', false], [60, '1m', false],
    [61, '1m', true], [3599, '59m', true], [3600, '1h', true],
  ];
  const samples = cases.map(([age]) => {
    const badge = {};
    return {dateTime: new Date(now - age * 1000).toISOString(), badge,
      closest: () => ({dataset: {staleAfter: '60'}, querySelector: () => badge})};
  });
  const invalid = {dateTime: '', textContent: 'Unknown'};
  update(t, [...samples, invalid], []);
  cases.forEach(([, elapsed, stale], i) => {
    assert.equal(samples[i].textContent, `Sampled ${elapsed} ago`);
    assert.equal(samples[i].badge.hidden, !stale);
  });
  assert.equal(invalid.textContent, 'Unknown');
});

test('recovery countdown rounds up, distinguishes a reached threshold, and ignores stale estimates', t => {
  const cases = [
    [60001, false, 'about 2 minutes remaining'], [60000, false, 'about 1 minute remaining'],
    [59999, false, 'less than 1 minute remaining'], [0, false, 'Threshold reached; waiting for final checks.'],
    [0, true, 'Recovery status unavailable; refresh required.'],
  ];
  const countdowns = cases.map(([ms, stale]) => ({
    dataset: {recoveryCountdown: new Date(now + ms).toISOString()}, closest: () => stale,
  }));
  update(t, [], countdowns);
  assert.deepEqual(countdowns.map(c => c.textContent), cases.map(([, , text]) => text));
});
