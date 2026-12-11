'use strict';
(() => {
  const status = document.getElementById('view-status');
  const refresh = document.getElementById('refresh-view');
  const requests = new WeakMap();
  const abortedSIMPolls = new WeakSet();
  // HTMX aborts the poll synchronously when a switch takes priority.
  document.addEventListener('htmx:abort', event => {
    if (event.target.id === 'sim-status' && event.target.hasAttribute('aria-busy')) {
      abortedSIMPolls.add(event.target);
    }
  }, true);
  const comparisonRequests = new WeakMap();
  const supersededComparison = ({target, xhr}) => target?.id === 'compare-panel' && comparisonRequests.get(target) !== xhr;
  const feedback = (panel, message, failed) => {
    let note = panel.nextElementSibling;
    if (!note?.matches('[data-live-feedback]')) {
      note = document.createElement('p');
      note.dataset.liveFeedback = '';
      note.className = 'live-feedback';
      note.setAttribute('role', 'status');
      panel.after(note);
    }
    if (failed !== undefined) panel.classList.toggle('live-stale', failed);
    const text = message && panel.classList.contains('live-stale') && failed === undefined ? message + ' Last displayed values may be stale.' : message;
    if (note.textContent !== text) note.textContent = text;
    note.hidden = !text;
    return note;
  };
  const pausedReason = panel => {
    if (panel.querySelector('[data-history-page]:not([data-history-page="0"])')) return 'Older history is paused. Choose Newer to return to live incidents.';
    if (panel.querySelector('details[open]')) return 'Updates paused while details are open. Close details to resume.';
    if (panel.contains(document.activeElement)) return 'Updates paused while you use this card.';
    return '';
  };
  const updateAges = () => {
    document.querySelectorAll('time[data-sampled-at]').forEach(time => {
      const age = Math.max(0, Math.floor((Date.now() - Date.parse(time.dateTime)) / 1000));
      if (!Number.isFinite(age)) return;
      const elapsed = age < 60 ? `${age}s` : age < 3600 ? `${Math.floor(age / 60)}m` : `${Math.floor(age / 3600)}h`;
      time.textContent = `Sampled ${elapsed} ago`;
      const freshness = time.closest('[data-stale-after]');
      if (freshness) freshness.querySelector('[data-stale-badge]').hidden = age <= Number(freshness.dataset.staleAfter);
    });
    document.querySelectorAll('[data-recovery-countdown]').forEach(countdown => {
      if (countdown.closest('.live-stale')) {
        const message = 'Recovery status unavailable; refresh required.';
        if (countdown.textContent !== message) countdown.textContent = message;
        return;
      }
      const remaining = Date.parse(countdown.dataset.recoveryCountdown) - Date.now();
      if (!Number.isFinite(remaining)) return;
      const minutes = Math.ceil(remaining / 60000);
      const text = remaining <= 0 ? 'Threshold reached; waiting for final checks.' : remaining < 60000 ? 'less than 1 minute remaining' : `about ${minutes} ${minutes === 1 ? 'minute' : 'minutes'} remaining`;
      if (countdown.textContent !== text) countdown.textContent = text;
    });
  };
  const refreshView = () => {
    if (!document.hidden) htmx.trigger(document.body, 'refresh-view');
  };
  refresh?.addEventListener('click', refreshView);
  document.addEventListener('click', event => {
    const retry = event.target.closest('[data-retry-fragment]');
    if (!retry) return;
    const panel = retry.closest('[data-live-feedback]').previousElementSibling;
    htmx.trigger(panel, 'retry-fragment');
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) { updateAges(); refreshView(); }
  });
  document.addEventListener('input', event => {
    const form = event.target.closest('form');
    if (form) form.dataset.unsaved = '';
  });
  document.addEventListener('htmx:configRequest', event => {
    if (event.detail.elt.id !== 'compare-panel') return;
    const range = event.detail.elt.querySelector('[data-compare-range]')?.dataset.compareRange;
    if (range) {
      event.detail.path = event.detail.path.split('?')[0];
      event.detail.parameters.range = range;
    }
  });
  document.addEventListener('htmx:beforeSend', event => {
    if (event.detail.target.id !== 'compare-panel') return;
    comparisonRequests.set(event.detail.target, event.detail.xhr);
    event.detail.target.setAttribute('aria-busy', 'true');
  });
  // Cancel obsolete transport warnings before global connection handlers run.
  for (const name of ['htmx:sendError', 'htmx:timeout']) {
    document.addEventListener(name, event => {
      if (supersededComparison(event.detail)) event.preventDefault();
    }, true);
  }
  // Only live data regions poll. Form fragments remain untouched while editing.
  document.addEventListener('htmx:beforeRequest', event => {
    const source = event.detail.elt;
    if (event.detail.requestConfig.verb === 'get' && event.detail.target.querySelector('form[data-unsaved]')) {
      event.preventDefault();
      if (status) status.textContent = 'Unsaved changes kept. Save settings before reloading this section.';
      return;
    }
    if (!source.matches('[data-live], [data-initial]')) return;
    const live = source.matches('[data-live]');
    const reason = live ? pausedReason(source) : '';
    if ((live && document.hidden) || source.getAttribute('aria-busy') === 'true' || reason) {
      event.preventDefault();
      if (reason) feedback(source, reason);
      return;
    }
    source.setAttribute('aria-busy', 'true');
    requests.set(event.detail.xhr, source);
  });
  // Keep the selected incident page and open evidence stable, even if a request
  // started before the user expanded details or moved focus into the card.
  document.addEventListener('htmx:beforeSwap', event => {
    const source = requests.get(event.detail.xhr);
    const target = event.detail.target;
    if (target.id === 'sim-status' && event.detail.shouldSwap) {
      const fragment = new DOMParser().parseFromString(event.detail.serverResponse, 'text/html');
      const state = fragment.querySelector('[data-sim-slot]');
      if (!state) return;
      event.detail.shouldSwap = false;
      const fields = ['[data-sim-reading]', '[data-sim-time]', '[data-sim-message]'];
      const recovered = state.dataset.canSwitch === 'true' && target.parentElement.querySelector('[data-sim-action-error] [data-clear-when-ready]');
      if (event.detail.requestConfig.verb === 'post' || recovered) fields.push('[data-sim-action-error]');
      for (const selector of fields) {
        const current = target.parentElement.querySelector(selector);
        const next = fragment.querySelector(selector);
        if (current.innerHTML !== next.innerHTML) current.replaceChildren(...next.childNodes);
      }
      for (const button of target.parentElement.querySelectorAll('button[name="slot"]')) {
        const slot = button.value;
        const label = slot === state.dataset.simSlot ? `Set SIM ${slot} as default` : `Switch to SIM ${slot}`;
        if (button.textContent !== label) button.textContent = label;
        const disabled = state.dataset.canSwitch !== 'true' || (state.dataset.canActivate === 'false' && slot !== state.dataset.simSlot);
        if (button.disabled !== disabled) button.disabled = disabled;
      }
      return;
    }
    // Period buttons and live refreshes can finish out of order.
    if (supersededComparison(event.detail)) {
      event.detail.shouldSwap = false;
      event.detail.isError = false;
      return;
    }
    if (event.detail.requestConfig.verb === 'get' && target.querySelector('form[data-unsaved]')) {
      event.detail.shouldSwap = false;
      if (status) status.textContent = 'Unsaved changes kept. Save settings before reloading this section.';
      return;
    }
    if (source?.matches('[data-live]') && pausedReason(target)) {
      event.detail.shouldSwap = false;
      feedback(target, pausedReason(target));
    }
  });
  document.addEventListener('htmx:afterRequest', event => {
    const source = event.detail.target.id === 'compare-panel' ? event.detail.target : event.detail.elt;
    if (!source.matches('[data-live], [data-initial]')) return;
    if (supersededComparison(event.detail)) return;
    source.removeAttribute('aria-busy');
    if (abortedSIMPolls.delete(source)) return;
    if (event.detail.successful) {
      if (source.matches('[data-initial]') && source.nextElementSibling?.contains(document.activeElement)) {
        source.tabIndex = -1;
        source.focus();
      }
      const reason = source.matches('[data-live]') ? pausedReason(source) : '';
      feedback(source, reason, reason ? undefined : false);
      if (!reason && status) status.textContent = `View refreshed at ${new Date().toLocaleTimeString()}. Sample times show measurement age.`;
    } else {
      const expired = event.detail.xhr.status === 401;
      const initial = source.matches('[data-initial]');
      const note = feedback(source, expired ? 'Session expired. Reload this page to sign in.' : initial ? 'Could not load this section. ' : 'Refresh failed. Last displayed values may be stale.', true);
      if (initial) {
        source.querySelector('.loading')?.remove();
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'quiet';
        button.textContent = expired ? 'Reload to sign in' : 'Retry';
        if (expired) button.addEventListener('click', () => location.reload());
        else button.dataset.retryFragment = '';
        note.append(button);
      }
    }
    updateAges();
  });
  document.addEventListener('htmx:afterSwap', updateAges);
  document.addEventListener('toggle', event => {
    if (event.target.matches('details') && !event.target.open && !document.hidden) {
      const panel = event.target.closest('[data-live]');
      if (panel && !pausedReason(panel)) htmx.trigger(panel, 'refresh-view');
    }
  }, true);
  updateAges();
  window.setInterval(() => { if (!document.hidden) updateAges(); }, 15000);
})();
