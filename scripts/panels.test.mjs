import assert from 'node:assert/strict';
import {test} from 'node:test';
import {once} from 'node:events';
import {installDOM} from './test-dom.mjs';

test('refresh clicks during a live poll request one fresh reading after it finishes', async t => {
  installDOM(t, `<button id="refresh-view">Refresh view</button>
    <div data-live data-source="/ui/modem/sim" data-events="refresh-view" data-region="#sim-time">
      <div id="sim-time"></div>
    </div>`);
  Object.defineProperty(document, 'hidden', {value: false});
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const first = Promise.withResolvers();
  const replies = [first.promise, new Response('Confirmed')];
  const fetch = t.mock.method(globalThis, 'fetch', async (_url, options) => {
    assert.equal(options.method, 'GET');
    return replies.shift();
  });
  const poll = loadPanel(document.querySelector('[data-live]'));
  document.querySelector('#refresh-view').click();
  document.querySelector('#refresh-view').click();
  assert.equal(fetch.mock.callCount(), 1);
  first.resolve(new Response('Verifying'));
  await poll;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(document.querySelector('#sim-time').textContent, 'Confirmed');
});

test('pagination updates only the selected evidence timeline and keeps focus there', async t => {
  installDOM(t, `<div class="timeline-slot">First</div><div class="timeline-slot">
    <button data-source="/ui/windows/2?page=1" data-region="timeline" data-focus-key="timeline-page">Later</button></div>`);
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  t.mock.method(globalThis, 'fetch', async () => new Response('<h3 tabindex="-1" data-focus-key="timeline-page">Recovery</h3>'));
  const button = document.querySelector('button');
  button.focus();
  await loadPanel(button);
  assert.equal(document.querySelector('.timeline-slot').textContent, 'First');
  assert.equal(document.activeElement.textContent, 'Recovery');
});

test('busy comparison keeps previous results and offers a retry', async t => {
  installDOM(t, '<section data-source="/ui/compare">Last comparison</section>');
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  t.mock.method(globalThis, 'fetch', async () => new Response(null, {status: 429}));
  const panel = document.querySelector('section');
  await loadPanel(panel);
  assert.equal(panel.textContent, 'Last comparison');
  assert.match(panel.nextElementSibling.textContent, /Server busy/);
  assert.equal(panel.nextElementSibling.querySelector('button').textContent, 'Retry');
});

test('a late panel response cannot replace a newer selection', async t => {
  installDOM(t, '<section></section>');
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const panel = document.querySelector('section');
  const older = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', url => url.endsWith('/old') ? older.promise : Promise.resolve(new Response('New selection')));
  const pending = loadPanel(panel, {url: '/old'});
  await loadPanel(panel, {url: '/new'});
  older.resolve(new Response('Old selection'));
  await pending;
  assert.equal(panel.textContent, 'New selection');
});

test('failed panel submission unlocks controls and preserves the draft', async t => {
  installDOM(t, '<form><input name="note" value="draft"><button>Save</button></form>');
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const form = document.querySelector('form');
  const reply = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', () => reply.promise);
  const pending = loadPanel(form);
  assert.equal(form.elements.note.disabled, true);
  reply.resolve(new Response('Invalid note', {status: 400}));
  await pending;
  assert.equal(form.elements.note.value, 'draft');
  assert.equal(form.elements.note.disabled, false);
  assert.equal(form.querySelector('button').disabled, false);
  assert.equal(form.nextElementSibling.textContent, 'Invalid note');
});

test('retry replaces a failed initial load and restores keyboard focus', {timeout: 5000}, async t => {
  installDOM(t, '<div id="action-status" role="status"></div><section data-initial data-source="/summary"><p class="loading">Loading</p></section>');
  Object.defineProperty(document, 'hidden', {value: false});
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const panel = document.querySelector('section');
  const responses = [new Response(null, {status: 503}), new Response(null, {status: 503}), new Response('Live summary')];
  t.mock.method(globalThis, 'fetch', async () => responses.shift());
  await loadPanel(panel);
  assert.equal(panel.querySelector('.loading'), null);
  assert.match(panel.nextElementSibling.textContent, /Could not load this section/);
  const retry = panel.nextElementSibling.querySelector('button');
  retry.focus();
  const failed = once(document, 'panel-complete');
  retry.click();
  await failed;
  assert.equal(document.activeElement, retry);
  assert.equal(document.getElementById('action-status').textContent, 'Could not load this section.');
  assert.equal(panel.nextElementSibling.hasAttribute('role'), false);
  const complete = once(document, 'panel-complete');
  retry.click();
  await complete;
  assert.equal(panel.textContent, 'Live summary');
  assert.equal(panel.nextElementSibling.hidden, true);
  assert.equal(document.activeElement, panel);
});

test('concurrent expired reads preserve displayed values and offer one sign-in instead of retries', async t => {
  installDOM(t, '<div role="alert" id="session-expiry"></div><section data-source="/summary">Last reading</section><section data-source="/layers"></section>');
  history.replaceState(null, '', '/diagnostics#mobile-radio');
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  t.mock.method(globalThis, 'fetch', async () => new Response(null, {status: 401}));
  const panel = document.querySelector('section');
  await Promise.all([...document.querySelectorAll('section')].map(section => loadPanel(section)));
  assert.equal(panel.textContent, 'Last reading');
  const feedback = document.getElementById('session-expiry');
  assert.match(feedback.textContent, /Session expired/);
  assert.equal(document.querySelectorAll('a').length, 1);
  assert.equal(feedback.querySelector('a').href, 'https://example.test/diagnostics');
  assert.equal(feedback.querySelector('button'), null);
});
