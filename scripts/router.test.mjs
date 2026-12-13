import assert from 'node:assert/strict';
import {once} from 'node:events';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('back and forward restore the route despite a late response from an earlier navigation', {timeout: 5000}, async t => {
  const window = installDOM(t, '<nav class="page-nav"><a href="/">Overview</a><a href="/settings">Settings</a></nav><main>Overview</main>');
  const {startRouter} = await import('../internal/app/web/static/router.js');
  const late = Promise.withResolvers();
  let first = true;
  t.mock.method(globalThis, 'fetch', async url => {
    if (first) { first = false; return late.promise; }
    const title = url.pathname === '/' ? 'Overview' : 'Settings';
    return new Response(`<main data-title="${title}">${title}</main>`);
  });
  startRouter();
  document.querySelector('[href="/settings"]').click();
  assert.equal(location.pathname, '/settings');
  const back = once(document, 'page-ready');
  history.back();
  await back;
  late.resolve(new Response('<main data-title="Obsolete">Obsolete</main>'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(document.querySelector('main').textContent, 'Overview');
  assert.equal(window.location.pathname, '/');
  const forward = once(document, 'page-ready');
  history.forward();
  await forward;
  assert.equal(document.title, 'Settings');
  assert.equal(document.querySelector('[aria-current="page"]').pathname, '/settings');
});

test('failed navigation offers a retry without adding another history entry', {timeout: 5000}, async t => {
  installDOM(t, '<nav class="page-nav"><a href="/reports">Reports</a></nav><main></main>');
  const {startRouter} = await import('../internal/app/web/static/router.js');
  const requests = [];
  t.mock.method(globalThis, 'fetch', async url => {
    requests.push(url.pathname);
    return requests.length === 1 ? new Response(null, {status: 503}) : new Response('<main data-title="Reports">Report list</main>');
  });
  startRouter();
  document.querySelector('a').click();
  await new Promise(resolve => setImmediate(resolve));
  assert.match(document.querySelector('[role=status]').textContent, /Could not load/);
  assert.equal(document.querySelector('main').hasAttribute('aria-busy'), false);
  const entries = history.length;
  const ready = once(document, 'page-ready');
  document.querySelector('main button').click();
  await ready;
  assert.deepEqual(requests, ['/reports', '/reports']);
  assert.equal(history.length, entries);
  assert.equal(document.activeElement.textContent, 'Report list');
});
