import {updateAges} from './readings.js';
import {announce, trackSubmission} from './forms.js';

const pending = new Map();
const pendingWrites = new Map();
const failedSelections = new WeakSet();
const visible = new Set();
const nextPoll = new WeakMap();
const registered = new WeakSet();
let frozenAt;
let refreshId = 0;
const pauseKey = 'stormwarden.pauseLiveUpdates';
try {
  if (window.sessionStorage.getItem(pauseKey)) frozenAt = Date.now();
} catch { /* Storage is optional; the in-page control still works. */ }
const nearViewport = new IntersectionObserver(entries => {
  for (const {target, isIntersecting} of entries) {
    if (!target.isConnected) continue;
    if (isIntersecting) {
      visible.add(target);
      if (target.hasAttribute('data-load')) loadPanel(target);
    } else visible.delete(target);
  }
}, {rootMargin: '250px'});

function feedback(panel, text, failed = false, retry, live = true) {
  let note = panel.nextElementSibling;
  if (!note?.matches('[data-live-feedback]')) {
    if (!text) return;
    note = document.createElement('p');
    note.dataset.liveFeedback = '';
    note.className = 'live-feedback';
    panel.after(note);
  }
  if (live) note.setAttribute('role', 'status');
  else note.removeAttribute('role');
  panel.classList.toggle('live-stale', failed);
  if (retry) {
    let button = note.querySelector('[data-retry-fragment]');
    if (!button) {
      note.textContent = text + ' ';
      button = document.createElement('button');
      button.type = 'button';
      button.textContent = 'Retry';
      button.dataset.retryFragment = '';
      note.append(button);
    } else if (note.firstChild.data !== text + ' ') {
      note.firstChild.data = text + ' ';
    }
    button.onclick = retry;
  } else if (note.textContent !== text) note.textContent = text;
  note.hidden = !text;
}

function expiredSession() {
  const notice = document.getElementById('session-expiry');
  if (!notice || notice.hasChildNodes()) return;
  const link = document.createElement('a');
  // A fragment-only navigation would leave the expired document on screen.
  link.href = location.href.split('#')[0];
  link.textContent = 'Reload to sign in';
  notice.append('Session expired. ', link);
  // A late read must not restart a countdown or clear the stale warning.
  for (const [region, request] of pending) if (!request.form) cancel(region);
  for (const button of document.querySelectorAll('#pause-view, #refresh-view')) button.setAttribute('aria-disabled', 'true');
  const status = document.getElementById('view-status');
  if (status) status.textContent = 'Live updates stopped. Readings may be stale.';
}

function updatePanelReadings() {
  // An in-flight save can still return a new recovery card after expiry.
  if (document.querySelector('#session-expiry a')) {
    for (const panel of document.querySelectorAll('[data-live]')) panel.classList.add('live-stale');
  }
  updateAges(frozenAt);
}

function paused(panel) {
  for (const details of panel.querySelectorAll('details[open]')) {
    if (!details.closest('details:not([open])')) return 'Updates paused while details are open. Close details to resume.';
  }
  // Retry can focus the panel itself. Updating its children preserves that focus.
  if (panel.contains(document.activeElement) && (panel !== document.activeElement || panel.hasAttribute('data-replace'))) {
    return 'Updates paused while you use this card.';
  }
  return '';
}

function regionFor(source) {
  const selector = source.dataset.region;
  if (!selector) return source;
  if (selector === 'next') return source.nextElementSibling;
  if (selector === 'timeline') return source.closest('.timeline-slot');
  return document.querySelector(selector);
}

function cancel(region) {
  const request = pending.get(region);
  if (!request) return;
  pending.delete(region);
  // Leaving the page detaches a submitted action; it must not interrupt the server's write.
  if (!request.form) request.controller.abort();
  request.source.removeAttribute('aria-busy');
  region.removeAttribute('aria-busy');
}

export function leavePage() {
  refreshId++;
  for (const region of pending.keys()) cancel(region);
  nearViewport.disconnect();
  visible.clear();
}

function observePanels(root) {
  for (const panel of [root, ...root.querySelectorAll('[data-load], [data-poll]')]) {
    if (!panel.matches('[data-load], [data-poll]') || registered.has(panel)) continue;
    registered.add(panel);
    nextPoll.set(panel, Date.now() + Number(panel.dataset.poll) * 1000);
    if (panel.id === 'summary' && panel.hasAttribute('data-load')) loadPanel(panel);
    nearViewport.observe(panel);
  }
  for (const panel of visible) {
    if (!panel.isConnected) {
      visible.delete(panel);
      nearViewport.unobserve(panel);
    }
  }
}

export function mountPanels(root = document.body) {
  if (frozenAt) frozenAt = Date.now();
  showPauseState();
  observePanels(root);
  updateAges(frozenAt);
}

function refreshGroup(name, options) {
  const reads = [];
  if (document.hidden) return reads;
  const selector = `[data-events~="${CSS.escape(name)}"]` + (options?.refresh ? ', [data-poll]' : '');
  for (const panel of document.querySelectorAll(selector)) {
    if (!panel.hasAttribute('data-load')) reads.push(loadPanel(panel, options));
  }
  return reads;
}

function showPauseState() {
  const button = document.getElementById('pause-view');
  if (!button) return;
  button.textContent = frozenAt ? 'Resume live updates' : 'Pause live updates';
  document.getElementById('view-status').textContent = frozenAt ?
    `Updates paused at ${new Date(frozenAt).toLocaleTimeString()}. Readings may be stale. SIM controls and recovery warnings stay live.` :
    document.querySelector('.settings-page') ? 'Settings stay put while you edit.' : 'View updates automatically';
}

function toggleUpdates() {
  refreshId++;
  frozenAt = frozenAt ? undefined : Date.now();
  try {
    if (frozenAt) window.sessionStorage.setItem(pauseKey, '1');
    else window.sessionStorage.removeItem(pauseKey);
  } catch { /* The preference still survives dashboard navigation. */ }
  showPauseState();
  updateAges(frozenAt);
  if (!frozenAt) refreshGroup('refresh-view');
  announce(frozenAt ? document.getElementById('view-status').textContent : 'Live updates resumed.');
}

async function refreshView() {
  const id = ++refreshId;
  const results = await Promise.all(refreshGroup('refresh-view', {refresh: id}));
  if (id !== refreshId || document.querySelector('#session-expiry a')) return;
  if (frozenAt && results.includes(true)) {
    frozenAt = Date.now();
    showPauseState();
    updateAges(frozenAt);
  }
  announce(results.includes(false) ? 'Refresh incomplete. Check the affected sections.' :
    !results.includes(true) ? 'No sections available to refresh.' :
    results.includes(undefined) ? 'View refreshed. Paused or busy sections were skipped.' : 'View refreshed.');
}

function render(region, html, replace, url, essential) {
  const fragment = document.createElement('template');
  fragment.innerHTML = html;
  // Overview receives recovery warnings and radio readings in the same response.
  if (essential) {
    const warning = fragment.content.querySelector('[data-essential]');
    if (!warning) throw new Error('Missing live warning');
    essential.replaceWith(warning);
    return region;
  }
  region.dispatchEvent(new CustomEvent('panel-render', {bubbles: true, detail: {fragment, url}}));
  const result = replace ? fragment.content.firstElementChild : region;
  if (replace) region.replaceWith(fragment.content);
  else region.replaceChildren(fragment.content);
  if (result) observePanels(result);
  return result;
}

// Reads may be superseded; writes are sent once, only by a user gesture.
export async function loadPanel(source, options = {}) {
  const region = options.region ?? regionFor(source);
  if (!region || !source.isConnected) return;
  const form = source.matches('form');
  const auto = source.matches('[data-live], [data-initial], [data-events]');
  const pausable = source.matches('[data-live]') && !source.matches('[data-load], [data-essential]') && !options.retry;
  const essential = pausable && source.querySelector(':scope > [data-essential]');
  const frozen = () => pausable && frozenAt && options.refresh !== refreshId;
  // The initial radio read can fail before the live warning exists.
  const blocked = () => frozen() && !essential && !source.hasAttribute('data-has-essential');
  if (auto && (failedSelections.has(region) || blocked() || document.querySelector('#session-expiry a'))) return;
  const detail = {source, options, pause: '', cancelRead: region => { if (!pending.get(region)?.form) cancel(region); }};
  if (!region.dispatchEvent(new CustomEvent('panel-request', {bubbles: true, cancelable: true, detail}))) return detail.deferred?.promise;
  const previous = pending.get(region);
  if (previous && (auto || previous.form)) {
    // The pending poll may already have read the state before the click.
    if (options.refresh && previous.source === source && !previous.form) {
      previous.done ??= Promise.withResolvers();
      const current = await previous.done.promise;
      if (options.refresh !== refreshId || !current?.hasAttribute('data-source')) return;
      return loadPanel(current, options);
    }
    return;
  }
  if (!form && region.querySelector('form[data-unsaved]')) return;
  const reason = auto && (detail.pause || paused(source));
  if (auto && (document.hidden || reason)) {
    if (!document.hidden && source.hasAttribute('data-live')) feedback(source, reason, source.classList.contains('live-stale'));
    return;
  }
  cancel(region);
  failedSelections.delete(region);
  source.removeAttribute('data-load');
  const controller = new AbortController();
  const request = {source, controller, form};
  pending.set(region, request);
  const path = new URL(options.url || (form ? source.action : source.dataset.source), location.href).href;
  const body = form ? new URLSearchParams(new FormData(source, options.submitter)) : undefined;
  const lockForm = form && !source.hasAttribute('data-command-status');
  const finishForm = lockForm && trackSubmission(source, region, options.submitter);
  const result = lockForm && region.dataset.message && document.getElementById(region.dataset.message);
  const disabled = lockForm ? [...source.elements].filter(control => 'disabled' in control && !control.disabled) : [];
  if (lockForm) {
    for (const other of document.querySelectorAll('form[data-region]')) {
      if (other !== source && regionFor(other) === region) {
        disabled.push(...other.querySelectorAll('button[type="submit"]:enabled'));
      }
    }
  }
  disabled.forEach(control => { control.disabled = true; });
  if (!lockForm && !region.contains(source)) source.setAttribute('aria-busy', 'true');
  region.setAttribute('aria-busy', 'true');
  if (lockForm) {
    if (result) result.hidden = true;
    feedback(source, '');
    feedback(region, '');
  }
  let timeout;
  let transport;
  let changed = region;
  let eventName;
  let fieldName;
  let message;
  let success = false;
  try {
    if (!form) {
      const writes = [...pendingWrites].filter(([, urls]) => urls.has(path)).map(([write]) => write);
      if (writes.length) await Promise.allSettled(writes);
      if (controller.signal.aborted || !region.isConnected) return;
    }
    timeout = setTimeout(() => controller.abort(new DOMException('Request timed out', 'TimeoutError')), form ? 120000 : 30000);
    transport = fetch(path, {method: form ? 'POST' : 'GET', body,
      signal: controller.signal, headers: {'X-Panel-Request': 'true', 'X-Panel-Target': region.id}});
    if (form) {
      // These reads rebuild the form or its enclosing card after navigation.
      const urls = new Set([path]);
      for (let panel = region; panel; panel = panel.parentElement) {
        if (panel.dataset.source) urls.add(new URL(panel.dataset.source, location.href).href);
      }
      pendingWrites.set(transport, urls);
    }
    const response = await transport;
    if (response.headers.get('X-Panel-Reload')) { location.reload(); return; }
    fieldName = response.headers.get('X-Panel-Field');
    if (!response.ok) {
      const validation = form && response.status === 400 && response.headers.get('Content-Type')?.startsWith('text/plain')
        ? (await response.text()).trim() : '';
      throw Object.assign(new Error(response.statusText), {status: response.status, validation});
    }
    const html = await response.text();
    if (pending.get(region) !== request || !region.isConnected) return;
    if (!form && (region.querySelector('form[data-unsaved]') || (auto && paused(region)) || blocked())) return;
    const destination = response.headers.get('X-Panel-Target');
    const target = destination ? document.querySelector(destination) : region;
    if (form && target !== region) feedback(region, '');
    const feedbackOwner = auto ? source : region;
    const restoreFocus = feedbackOwner.nextElementSibling?.matches('[data-live-feedback]') && feedbackOwner.nextElementSibling.contains(document.activeElement);
    const focusKey = target?.contains(document.activeElement) && document.activeElement.dataset.focusKey;
    const pageChange = source.dataset.focusKey === 'incident-page' && (source === document.activeElement || restoreFocus);
    changed = render(target, html, !destination && (options.replace ?? source.hasAttribute('data-replace')), path, frozen() && essential);
    success = true;
    feedback(auto && source.isConnected ? source : changed, '');
    updatePanelReadings();
    if (pageChange) {
      const heading = changed.querySelector('h3');
      heading?.focus({preventScroll: true});
      heading?.scrollIntoView({block: 'start'});
    } else if (focusKey) {
      changed?.querySelector(`[data-focus-key="${CSS.escape(focusKey)}"]`)?.focus();
    } else if (restoreFocus) {
      const focusTarget = feedbackOwner.isConnected ? feedbackOwner : changed;
      if (focusTarget) { focusTarget.tabIndex = -1; focusTarget.focus(); }
    }
    const status = document.getElementById('view-status');
    if (status && !frozenAt && auto && !status.closest('.settings-page')) status.textContent = `View refreshed ${new Date().toLocaleTimeString()}`;
    if (lockForm) {
      message = response.headers.get('X-Panel-Message');
      if (message && result) {
        result.textContent = message;
        result.hidden = false;
      }
      if (changed.id === 'modem') message = changed.querySelector('.alert.error')?.textContent || 'Radio readings refreshed.';
    }
    eventName = response.headers.get('X-Panel-Event');
    return true;
  } catch (error) {
    if (pending.get(region) !== request || !region.isConnected) return;
    if (blocked() && error.status !== 401) return;
    const initial = source.hasAttribute('data-initial') || region.querySelector('.loading');
    const panel = auto ? source : region;
    const expired = error.status === 401;
    if (!expired && !auto && !form && source !== region) failedSelections.add(region);
    if (initial) panel.querySelector('.loading')?.remove();
    if (expired) {
      panel.classList.add('live-stale');
      expiredSession();
    } else if (form) {
      message = error.validation || 'Request failed. Check the current state before trying again.';
      if (!fieldName || !source.elements.namedItem(fieldName)) feedback(error.validation ? source : panel, message, true, null, !lockForm);
    } else {
      message = error.status === 429 ? 'Server busy. Try again shortly.' :
        initial ? 'Could not load this section.' : 'Refresh failed. Last displayed values may be stale.';
      // An explicit retry needs feedback even when the error text is unchanged.
      feedback(panel, message, true, () => loadPanel(source, {...options, region, url: path, retry: true}), !options.retry);
      if (options.retry) announce(message);
    }
    document.dispatchEvent(new CustomEvent('panel-error', {detail: {status: error.status ?? 0}}));
    updatePanelReadings();
    return false;
  } finally {
    if (form) pendingWrites.delete(transport);
    clearTimeout(timeout);
    disabled.forEach(control => { control.disabled = false; });
    if (pending.get(region) === request) {
      pending.delete(region);
      source.removeAttribute('aria-busy');
      region.removeAttribute('aria-busy');
      if (finishForm) finishForm(changed, fieldName, message);
    } else if (finishForm) {
      finishForm(null);
    }
    document.dispatchEvent(new CustomEvent('panel-complete', {detail: {source, target: changed, success}}));
    if (eventName) refreshGroup(eventName);
    request.done?.resolve(source.isConnected ? source : changed);
  }
}

document.addEventListener('submit', event => {
  const form = event.target;
  if (!form.dataset.region) return;
  event.preventDefault();
  if (!form.dataset.confirm || window.confirm(form.dataset.confirm)) loadPanel(form, {submitter: event.submitter});
});
document.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button || button.getAttribute('aria-disabled') === 'true') return;
  if (button.dataset.source) loadPanel(button);
  else if (button.id === 'refresh-view') refreshView();
  else if (button.id === 'pause-view') toggleUpdates();
});
document.addEventListener('toggle', event => {
  const panel = event.target.closest('[data-live]');
  if (panel && event.target.matches('details:not([open])')) loadPanel(panel);
}, true);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    updateAges(frozenAt);
    for (const panel of visible) if (panel.hasAttribute('data-load')) loadPanel(panel);
    refreshGroup('refresh-view');
  }
});
setInterval(() => {
  if (document.hidden) return;
  for (const panel of visible) {
    if (!panel.dataset.poll || nextPoll.get(panel) > Date.now()) continue;
    nextPoll.set(panel, Date.now() + Number(panel.dataset.poll) * 1000);
    loadPanel(panel);
  }
}, 1000);
setInterval(() => { if (!document.hidden) updateAges(frozenAt); }, 15000);
