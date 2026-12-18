const firstShown = new WeakMap();

export function updateAges(frozenAt) {
  const now = Date.now();
  document.querySelectorAll('time[data-sampled-at]').forEach(time => {
    // Lazy loads and retries can first display a sample well after the pause.
    if (!firstShown.has(time)) firstShown.set(time, now);
    const asOf = frozenAt ? Math.max(frozenAt, firstShown.get(time)) : now;
    const age = Math.max(0, Math.floor((asOf - Date.parse(time.dateTime)) / 1000));
    if (!Number.isFinite(age)) return;
    const elapsed = age < 60 ? `${age}s` : age < 3600 ? `${Math.floor(age / 60)}m` : `${Math.floor(age / 3600)}h`;
    const text = `Sampled ${elapsed} ago`;
    if (time.textContent !== text) time.textContent = text;
    const freshness = time.closest('[data-stale-after]');
    if (freshness) freshness.querySelector('[data-stale-badge]').hidden = age <= Number(freshness.dataset.staleAfter);
  });
  document.querySelectorAll('[data-recovery-countdown]').forEach(countdown => {
    if (countdown.closest('.live-stale')) {
      const message = 'Recovery status unavailable; refresh required.';
      if (countdown.textContent !== message) countdown.textContent = message;
      return;
    }
    const remaining = Date.parse(countdown.dataset.recoveryCountdown) - now;
    if (!Number.isFinite(remaining)) return;
    const minutes = Math.ceil(remaining / 60000);
    const text = remaining <= 0 ? 'Threshold reached; waiting for final checks.' : remaining < 60000 ? 'less than 1 minute remaining' : `about ${minutes} ${minutes === 1 ? 'minute' : 'minutes'} remaining`;
    if (countdown.textContent !== text) countdown.textContent = text;
  });
}
