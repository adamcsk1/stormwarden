'use strict';
(() => {
  const baseHref = document.currentScript.dataset.baseHref;
  const tools = document.querySelector('.pwa-tools');
  const connection = document.getElementById('connection-status');
  const message = document.getElementById('connection-message');
  const showOffline = event => {
    if (event?.defaultPrevented) return;
    message.textContent = 'Connection unavailable. Displayed measurements may be outdated. Reload to check live data.';
    connection.hidden = false;
    tools.hidden = false;
  };
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  if (!navigator.onLine) showOffline();
  window.addEventListener('offline', showOffline);
  window.addEventListener('online', () => {
    if (!connection.hidden) message.textContent = 'Connection may be restored. Reload to get current measurements.';
  });
  document.addEventListener('panel-error', event => {
    if (!event.detail.status || event.detail.status >= 500) showOffline(event);
  });
  document.querySelectorAll('[data-pwa-reload]').forEach(button => button.addEventListener('click', () => location.reload()));

  if (!window.isSecureContext || !('serviceWorker' in navigator)) return;
  let requestedUpdate = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (requestedUpdate) location.reload();
    else if (document.getElementById('pwa-update')) document.getElementById('pwa-update').hidden = true;
  });
  navigator.serviceWorker.register(baseHref + 'sw.js', {scope: baseHref, updateViaCache: 'none'}).then(registration => {
    const showUpdate = () => {
      const update = document.getElementById('pwa-update');
      if (update) update.hidden = !registration.waiting;
    };
    showUpdate();
    document.addEventListener('page-ready', showUpdate);
    registration.addEventListener('updatefound', () => {
      const worker = registration.installing;
      worker?.addEventListener('statechange', () => { if (worker.state === 'installed' && navigator.serviceWorker.controller) showUpdate(); });
    });
    document.addEventListener('click', event => {
      if (!event.target.closest('#pwa-update-button')) return;
      if (!registration.waiting) { location.reload(); return; }
      requestedUpdate = true;
      registration.waiting.postMessage({type: 'ACTIVATE_UPDATE'});
    });
  }).catch(() => {
    // Installation is optional; the online application must still work.
  });
})();
