import {leavePage, mountPanels} from './panels.js';

let navigation;
let currentRoute = location.pathname + location.search;
let entry = history.state?.dashboardEntry ?? 0;
const positions = new Map();
const routeLinks = '.page-nav a, nav[aria-label="Device diagnostics"] a, main a[data-page]';

function markCurrent(url) {
  const devices = [...document.querySelectorAll('nav[aria-label="Device diagnostics"] a')];
  const section = devices.some(link => link.pathname === url.pathname) ? devices[0].pathname : url.pathname;
  for (const link of devices) markLink(link, url.pathname);
  for (const link of document.querySelectorAll('.page-nav a')) markLink(link, section);
}

function markLink(link, pathname) {
  if (link.pathname === pathname) link.setAttribute('aria-current', 'page');
  else link.removeAttribute('aria-current');
}

function restoreScroll(page, position, signal) {
  const restore = () => {
    window.scrollTo(...position);
    if (Math.abs(window.scrollY - position[1]) <= 1) stop();
  };
  // Lazy panels can make the requested offset reachable only after the shell renders.
  const observer = new ResizeObserver(restore);
  const listeners = new AbortController();
  const stop = () => {
    observer.disconnect();
    listeners.abort();
    signal.removeEventListener('abort', stop);
  };
  signal.addEventListener('abort', stop, {once: true});
  for (const event of ['pointerdown', 'wheel', 'touchstart', 'keydown']) {
    window.addEventListener(event, stop, {signal: listeners.signal, passive: true});
  }
  observer.observe(page);
  restore();
}

async function navigate(url, push, position) {
  // Signing back in elsewhere also changes the session bound to the dashboard shell.
  if (document.querySelector('#session-expiry a')) {
    if (push) location.assign(url);
    else location.reload();
    return;
  }
  navigation?.abort();
  const controller = new AbortController();
  navigation = controller;
  const main = document.querySelector('main');
  leavePage();
  if (push) {
    positions.set(entry, [window.scrollX, window.scrollY]);
    history.pushState({dashboardEntry: ++entry}, '', url);
    positions.delete(entry);
  }
  currentRoute = url.pathname + url.search;
  markCurrent(url);
  const label = [...document.querySelectorAll(routeLinks)].find(link => link.pathname === url.pathname)?.textContent || 'Page';
  const heading = document.createElement('h1');
  heading.textContent = label;
  const loading = document.createElement('p');
  loading.className = 'loading';
  loading.setAttribute('role', 'status');
  loading.textContent = `Loading ${label}…`;
  main.replaceChildren(heading, loading);
  main.setAttribute('aria-busy', 'true');
  try {
    const response = await fetch(url, {signal: AbortSignal.any([controller.signal, AbortSignal.timeout(30000)]), headers: {'X-Page-View': 'main'}});
    if (!response.ok) throw new Error(response.statusText);
    if (response.redirected) { if (!controller.signal.aborted) location.replace(response.url); return; }
    const next = new DOMParser().parseFromString(await response.text(), 'text/html');
    if (controller.signal.aborted) return;
    const page = next.querySelector('main');
    if (!page) throw new Error('Missing page');
    document.title = page.dataset.title;
    main.replaceWith(page);
    markCurrent(url);
    mountPanels(page);
    document.dispatchEvent(new Event('page-ready'));
    const fragment = url.hash && document.getElementById(decodeURIComponent(url.hash.slice(1)));
    const target = fragment ? fragment.querySelector('h2') || fragment : page.querySelector('h1') || page;
    target.tabIndex = -1;
    target.focus({preventScroll: true});
    if (position) restoreScroll(page, position, controller.signal);
    else (fragment ? target : page).scrollIntoView();
  } catch {
    if (controller.signal.aborted) return;
    loading.className = 'alert error';
    loading.textContent = 'Could not load this page. ';
    const retry = document.createElement('button');
    retry.textContent = 'Retry';
    retry.addEventListener('click', () => navigate(url, false, position));
    loading.append(retry);
    main.removeAttribute('aria-busy');
  }
}

export function startRouter() {
  history.scrollRestoration = 'manual';
  history.replaceState({...history.state, dashboardEntry: entry}, '');
  document.addEventListener('click', event => {
    const link = event.target.closest(routeLinks);
    if (!link || link.origin !== location.origin || event.defaultPrevented || event.button !== 0 ||
        event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || link.target || link.hasAttribute('download')) return;
    if (link.pathname === location.pathname && link.hash) return;
    event.preventDefault();
    navigate(new URL(link.href), true);
  });
  window.addEventListener('popstate', event => {
    if (location.pathname + location.search === currentRoute && (event.state?.dashboardEntry ?? entry) === entry) {
      // Native anchors share the current page; Back must not discard its forms.
      if (event.state?.dashboardEntry == null) history.replaceState({...event.state, dashboardEntry: entry}, '');
      return;
    }
    positions.set(entry, [window.scrollX, window.scrollY]);
    entry = event.state?.dashboardEntry ?? entry;
    navigate(new URL(location.href), false, positions.get(entry));
  });
}
