import {updateAges} from './readings.js';

const pending = new Map();
const pendingWrites = new Map();
const failedSelections = new WeakSet();
const visible = new Set();
const nextPoll = new WeakMap();
const registered = new WeakSet();
const nearViewport = new IntersectionObserver(entries => {
  for (const {target, isIntersecting} of entries) {
    if (!target.isConnected) continue;
    if (isIntersecting) {
      visible.add(target);
      if (target.hasAttribute('data-load')) loadPanel(target);
    } else visible.delete(target);
  }
}, {rootMargin: '250px'});

function feedback(panel, text, failed = false, retry) {
  let note = panel.nextElementSibling;
  if (!note?.matches('[data-live-feedback]')) {
    if (!text) return;
    note = document.createElement('p');
    note.dataset.liveFeedback = '';
    note.className = 'live-feedback';
    note.setAttribute('role', 'status');
    panel.after(note);
  }
  panel.classList.toggle('live-stale', failed);
  if (note.textContent !== text || retry) note.textContent = text;
  if (retry) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Retry';
    button.dataset.retryFragment = '';
    button.addEventListener('click', retry);
    note.append(' ', button);
  }
  note.hidden = !text;
}

function paused(panel) {
  for (const details of panel.querySelectorAll('details[open]')) {
    if (!details.closest('details:not([open])')) return 'Updates paused while details are open. Close details to resume.';
  }
  if (panel.contains(document.activeElement)) return 'Updates paused while you use this card.';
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
  observePanels(root);
  updateAges();
}

function refreshGroup(name, options) {
  if (document.hidden) return;
  for (const panel of document.querySelectorAll(`[data-events~="${CSS.escape(name)}"]`)) {
    if (!panel.hasAttribute('data-load')) loadPanel(panel, options);
  }
}

function render(region, html, replace, url) {
  const fragment = document.createElement('template');
  fragment.innerHTML = html;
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
  const auto = source.matches('[data-live], [data-initial]');
  if (auto && failedSelections.has(region)) return;
  const detail = {source, pause: '', cancelRead: region => { if (!pending.get(region)?.form) cancel(region); }};
  if (!region.dispatchEvent(new CustomEvent('panel-request', {bubbles: true, cancelable: true, detail}))) return;
  const previous = pending.get(region);
  if (previous && (auto || previous.form)) {
    // The pending poll may already have read the state before the click.
    if (options.refresh && previous.source === source && !previous.form) previous.refresh = true;
    return;
  }
  if (!form && region.querySelector('form[data-unsaved]')) return;
  const reason = auto && (detail.pause || paused(source));
  if (auto && (document.hidden || reason)) {
    if (!document.hidden) feedback(source, reason, source.classList.contains('live-stale'));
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
  const disabled = lockForm ? [...source.elements].filter(control => 'disabled' in control && !control.disabled) : [];
  if (lockForm) {
    for (const other of document.querySelectorAll('form[data-region]')) {
      if (other !== source && regionFor(other) === region) {
        disabled.push(...other.querySelectorAll('button[type="submit"]:enabled'));
      }
    }
  }
  disabled.forEach(control => { control.disabled = true; });
  source.setAttribute('aria-busy', 'true');
  region.setAttribute('aria-busy', 'true');
  if (lockForm) {
    source.querySelector('.alert.success')?.remove();
    feedback(source, '');
    feedback(region, 'Working…');
  }
  let timeout;
  let transport;
  let changed = region;
  let eventName;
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
    if (!response.ok) {
      const validation = form && response.status === 400 && response.headers.get('Content-Type')?.startsWith('text/plain')
        ? (await response.text()).trim() : '';
      throw Object.assign(new Error(response.statusText), {status: response.status, validation});
    }
    const html = await response.text();
    if (pending.get(region) !== request || !region.isConnected) return;
    if (!form && (region.querySelector('form[data-unsaved]') || (auto && paused(region)))) return;
    const destination = response.headers.get('X-Panel-Target');
    const target = destination ? document.querySelector(destination) : region;
    if (form && target !== region) feedback(region, '');
    const feedbackOwner = auto ? source : region;
    const restoreFocus = feedbackOwner.nextElementSibling?.matches('[data-live-feedback]') && feedbackOwner.nextElementSibling.contains(document.activeElement);
    const focusKey = target?.contains(document.activeElement) && document.activeElement.dataset.focusKey;
    changed = render(target, html, !destination && (options.replace ?? source.hasAttribute('data-replace')), path);
    success = true;
    feedback(auto && source.isConnected ? source : changed, '');
    updateAges();
    if (focusKey) {
      changed?.querySelector(`[data-focus-key="${CSS.escape(focusKey)}"]`)?.focus({preventScroll: true});
    } else if (restoreFocus) {
      const focusTarget = feedbackOwner.isConnected ? feedbackOwner : changed;
      if (focusTarget) { focusTarget.tabIndex = -1; focusTarget.focus(); }
    }
    const status = document.getElementById('view-status');
    if (status) status.textContent = `View refreshed ${new Date().toLocaleTimeString()}`;
    eventName = response.headers.get('X-Panel-Event');
  } catch (error) {
    if (pending.get(region) !== request || !region.isConnected) return;
    const initial = source.hasAttribute('data-initial') || region.querySelector('.loading');
    const panel = auto ? source : region;
    const expired = error.status === 401;
    if (error.validation) feedback(region, '');
    if (!expired && !auto && !form && source !== region) failedSelections.add(region);
    if (initial) panel.querySelector('.loading')?.remove();
    feedback(error.validation ? source : panel, expired ? 'Session expired. Reload this page to sign in.' :
      form ? error.validation || 'Request failed. Check the current state before trying again.' :
      error.status === 429 ? 'Server busy. Try again shortly.' :
      initial ? 'Could not load this section.' : 'Refresh failed. Last displayed values may be stale.', true,
    !expired && !form ? () => loadPanel(source, {...options, region, url: path}) : undefined);
    if (expired) {
      const link = document.createElement('a');
      link.href = location.href;
      link.textContent = 'Reload to sign in';
      panel.nextElementSibling.append(' ', link);
    }
    document.dispatchEvent(new CustomEvent('panel-error', {detail: {status: error.status ?? 0}}));
    updateAges();
  } finally {
    if (form) pendingWrites.delete(transport);
    clearTimeout(timeout);
    disabled.forEach(control => { control.disabled = false; });
    if (pending.get(region) === request) {
      pending.delete(region);
      source.removeAttribute('aria-busy');
      region.removeAttribute('aria-busy');
    }
    document.dispatchEvent(new CustomEvent('panel-complete', {detail: {source, target: changed, success}}));
    if (eventName) refreshGroup(eventName);
    if (request.refresh && success) loadPanel(source);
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
  if (!button) return;
  if (button.dataset.source) loadPanel(button);
  else if (button.id === 'refresh-view') refreshGroup('refresh-view', {refresh: true});
});
document.addEventListener('input', event => {
  const form = event.target.closest('form');
  if (!form || form.hasAttribute('data-unsaved')) return;
  form.dataset.unsaved = '';
  form.querySelector('.alert.success')?.remove();
});
document.addEventListener('toggle', event => {
  const panel = event.target.closest('[data-live]');
  if (panel && event.target.matches('details:not([open])')) loadPanel(panel);
}, true);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    updateAges();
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
setInterval(() => { if (!document.hidden) updateAges(); }, 15000);
