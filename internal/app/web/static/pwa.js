'use strict';
(() => {
  const baseHref = document.currentScript.dataset.baseHref;
  const tools = document.querySelector('.pwa-tools');
  const connection = document.getElementById('connection-status');
  const message = document.getElementById('connection-message');
  const update = document.getElementById('pwa-update');
  const install = document.getElementById('pwa-install');
  const syncTools = () => { tools.hidden = Array.from(tools.children).every(element => element.hidden); };
  const showOffline = () => {
    message.textContent = 'Connection unavailable. Displayed measurements may be outdated. Reload to check live data.';
    connection.hidden = false;
    syncTools();
  };
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  if (!navigator.onLine) showOffline();
  window.addEventListener('offline', showOffline);
  window.addEventListener('online', () => {
    if (!connection.hidden) message.textContent = 'Connection may be restored. Reload to get current measurements.';
  });
  document.addEventListener('htmx:sendError', showOffline);
  document.addEventListener('htmx:timeout', showOffline);
  document.addEventListener('htmx:responseError', event => {
    if (event.detail.xhr.status >= 500) showOffline();
  });
  document.querySelectorAll('[data-pwa-reload]').forEach(button => button.addEventListener('click', () => location.reload()));

  let prompt;
  window.addEventListener('beforeinstallprompt', event => {
    event.preventDefault();
    prompt = event;
    install.hidden = false;
    syncTools();
  });
  install.addEventListener('click', async () => {
    if (!prompt) return;
    await prompt.prompt();
    prompt = null;
    install.hidden = true;
    syncTools();
  });
  window.addEventListener('appinstalled', () => { install.hidden = true; prompt = null; syncTools(); });

  if (!window.isSecureContext || !('serviceWorker' in navigator)) return;
  let requestedUpdate = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (requestedUpdate) location.reload();
  });
  navigator.serviceWorker.register(baseHref + 'sw.js', {scope: baseHref, updateViaCache: 'none'}).then(registration => {
    const showUpdate = () => { if (registration.waiting) { update.hidden = false; syncTools(); } };
    showUpdate();
    registration.addEventListener('updatefound', () => {
      const worker = registration.installing;
      worker?.addEventListener('statechange', () => { if (worker.state === 'installed' && navigator.serviceWorker.controller) showUpdate(); });
    });
    document.getElementById('pwa-update-button').addEventListener('click', () => {
      if (!registration.waiting) { location.reload(); return; }
      requestedUpdate = true;
      registration.waiting.postMessage({type: 'ACTIVATE_UPDATE'});
    });
  }).catch(() => {
    // Installation is optional; the online application must still work.
  });
})();
