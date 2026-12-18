import assert from 'node:assert/strict';
import {once} from 'node:events';
import {before, test} from 'node:test';
import {installDOM} from './test-dom.mjs';

let loadPanel, mountPanels, leavePage;
before(async t => {
  installDOM(t, '');
  Object.defineProperty(document, 'hidden', {value: false});
  ({loadPanel, mountPanels, leavePage} = await import('../internal/app/web/static/panels.js'));
});

const status = '<div id="action-status" role="status"></div>';
const outlet = () => document.getElementById('action-status').textContent;

test('a submitted field survives card replacement, but a delayed error never grabs focus back', async t => {
  const card = `<section id="change"><form data-region="#change" data-replace>
    <details><summary>Interval</summary><label>Start<input name="start" aria-describedby="hint"></label></details>
    <p id="hint">Include a time zone</p><input name="note"><button type="submit">Save</button></form></section>`;
  document.body.innerHTML = status + card + '<button id="outside">Other action</button>';
  const delayed = Promise.withResolvers();
  const replies = [new Response(card.replace('</section>', '<p class="alert success">Saved.</p></section>')), delayed.promise];
  t.mock.method(globalThis, 'fetch', async () => replies.shift());
  document.querySelector('details').open = true;
  document.querySelector('input').focus();
  await loadPanel(document.querySelector('form'));
  const field = document.querySelector('input');
  assert.equal(document.activeElement, field);
  assert.equal(document.querySelector('details').open, true);
  assert.equal(outlet(), 'Saved.');
  field.value = 'draft';
  const saving = loadPanel(field.form);
  const outside = document.getElementById('outside');
  outside.focus();
  document.querySelector('details').open = false;
  delayed.resolve(new Response('Enter a time zone.', {status: 400, headers: {'X-Panel-Field': 'start'}}));
  await saving;
  assert.equal(document.activeElement, outside);
  assert.equal(document.querySelector('details').open, true);
  assert.equal(field.value, 'draft');
  assert.equal(field.getAttribute('aria-invalid'), 'true');
  const [id, hint] = field.getAttribute('aria-describedby').split(' ');
  assert.equal(document.getElementById(id).textContent, 'Enter a time zone.');
  assert.equal(hint, 'hint');
  assert.equal(outlet(), 'Enter a time zone.');
  field.form.elements.note.dispatchEvent(new Event('input', {bubbles: true}));
  assert.equal(field.getAttribute('aria-invalid'), 'true');
  assert.equal(document.getElementById(id).textContent, 'Enter a time zone.');
  field.dispatchEvent(new Event('input', {bubbles: true}));
  assert.equal(field.hasAttribute('aria-invalid'), false);
  assert.equal(field.getAttribute('aria-describedby'), 'hint');
  assert.equal(document.getElementById(id), null);
});

test('failed transport unlocks the initiating control before returning focus and announcing failure', async t => {
  document.body.innerHTML = status + '<section id="card"><form data-region="#card"><input value="draft"><button>Save</button></form></section>';
  const button = document.querySelector('button');
  button.focus();
  const fetch = t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('offline'); });
  const done = once(document, 'panel-complete');
  button.click();
  await done;
  assert.equal(document.activeElement, button);
  assert.equal(button.disabled, false);
  assert.equal(button.form.querySelector('input').value, 'draft');
  assert.match(outlet(), /Request failed/);
  assert.equal(fetch.mock.callCount(), 1);
});

test('a paused radio card updates only its recovery warning from the existing read', async t => {
  document.body.innerHTML = `${status}<p id="view-status"></p><button id="pause-view"></button>
    <div data-live data-source="/modem"><p>Old sample</p><div data-essential>No active degradation</div></div>`;
  const radio = document.querySelector('[data-live]');
  const first = radio.firstElementChild;
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('<p>Latest sample</p><div data-essential>Restart pending</div>'));
  const toggle = document.getElementById('pause-view');
  toggle.click();
  await loadPanel(radio);
  assert.equal(radio.firstElementChild, first);
  assert.equal(radio.lastElementChild.textContent, 'Restart pending');
  assert.equal(fetch.mock.callCount(), 1);
  toggle.click();
});

test('lazy readings freeze at first display while older readings stay frozen at pause', async t => {
  let now = Date.parse('2026-01-02T03:00:00Z');
  t.mock.method(Date, 'now', () => now);
  document.body.innerHTML = `${status}<p id="view-status"></p><button id="pause-view"></button>
    <time data-sampled-at datetime="2026-01-02T02:59:00Z"></time>
    <div data-live data-load data-source="/layers"></div>`;
  const toggle = document.getElementById('pause-view');
  toggle.click();
  t.after(() => toggle.click());
  now += 20 * 60000;
  t.mock.method(globalThis, 'fetch', async () => new Response(`<span data-stale-after="45">
    <time data-sampled-at datetime="2026-01-02T03:02:00Z"></time><span data-stale-badge hidden>Stale</span></span>`));
  await loadPanel(document.querySelector('[data-live]'));
  now += 5 * 60000;
  document.dispatchEvent(new Event('visibilitychange'));
  assert.deepEqual([...document.querySelectorAll('time')].map(time => time.textContent), ['Sampled 1m ago', 'Sampled 18m ago']);
  assert.equal(document.querySelector('[data-stale-badge]').hidden, false);
});

test('session expiry stops recovery estimates even when reads and saves finish late', async t => {
  const timing = '<span data-recovery-countdown="2026-01-01T00:00:00Z"></span>';
  document.body.innerHTML = `<div id="session-expiry"></div><p id="view-status"></p><button id="pause-view"></button>
    <div data-live data-source="/summary"></div>
    <div data-live data-source="/modem"><div data-essential>${timing}</div></div>
    <div id="settings"><form data-region="#settings" action="/save"><button>Save</button></form></div>`;
  const [summary, radio] = document.querySelectorAll('[data-live]');
  const delayed = Promise.withResolvers();
  const saving = Promise.withResolvers();
  const fetch = t.mock.method(globalThis, 'fetch', (url, options) => {
    if (options.method === 'POST') return saving.promise;
    return url.endsWith('/modem') ? delayed.promise : new Response(null, {status: 401});
  });
  const save = loadPanel(document.querySelector('form'));
  const poll = loadPanel(radio);
  await loadPanel(summary);
  delayed.resolve(new Response('Old snapshot'));
  saving.resolve(new Response(`<p class="alert success">Saved.</p><div data-live data-essential>${timing}</div>`));
  await Promise.all([save, poll]);
  await loadPanel(radio);
  assert.equal(fetch.mock.callCount(), 3);
  assert.equal(document.querySelectorAll('[data-live].live-stale').length, 3);
  assert.match(radio.textContent, /Recovery status unavailable/);
  assert.match(document.getElementById('settings').textContent, /Saved.+Recovery status unavailable/);
  document.getElementById('pause-view').click();
  assert.match(document.getElementById('view-status').textContent, /stopped.+stale/);
});

test('radio check cannot replace recovery controls focused before or during its follow-up read', async t => {
  const card = `<div id="modem-recovery" data-source="/modem-recovery" data-events="radio-checked" data-replace>
    <form><input type="checkbox" name="enabled"></form></div>`;
  document.body.innerHTML = `<section id="radio"><form data-region="#radio"><button>Check</button></form></section>${card}`;
  const checkbox = document.querySelector('input');
  const delayed = Promise.withResolvers();
  const fetch = t.mock.method(globalThis, 'fetch', async (_, options) => options.method === 'POST'
    ? new Response('<button>Checked</button>', {headers: {'X-Panel-Event': 'radio-checked'}}) : delayed.promise);
  const check = loadPanel(document.querySelector('#radio form'));
  checkbox.focus();
  await check;
  assert.equal(fetch.mock.callCount(), 1);
  document.querySelector('#radio button').focus();
  const read = loadPanel(document.getElementById('modem-recovery'));
  checkbox.focus();
  delayed.resolve(new Response(card));
  await read;
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(document.activeElement, checkbox);
});

test('refresh follows a replaced health card and waits for its post-click result', async t => {
  const card = text => `<section data-live data-replace data-poll="2" data-source="/mqtt-health">${text}</section>`;
  document.body.innerHTML = `${status}<button id="refresh-view">Refresh</button>${card('Original')}`;
  const pending = Promise.withResolvers();
  const current = Promise.withResolvers();
  const replies = [pending.promise, current.promise];
  const fetch = t.mock.method(globalThis, 'fetch', () => replies.shift());
  const poll = loadPanel(document.querySelector('section'));
  document.querySelector('button').click();
  pending.resolve(new Response(card('Before click')));
  await poll;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(outlet(), '');
  current.resolve(new Response(card('After click')));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(document.querySelector('section').textContent, 'After click');
  assert.equal(outlet(), 'View refreshed.');
});

test('a failed poll does not swallow a queued refresh or mask a failed refresh as skipped', async t => {
  document.body.innerHTML = `${status}<button id="refresh-view">Refresh</button>
    <section data-live data-source="/summary" data-events="refresh-view">Original</section>
    <section data-live data-source="/layers" data-events="refresh-view"></section>`;
  const pending = Promise.withResolvers();
  const replies = [pending.promise, new Response('Updated'), new Response(null, {status: 503})];
  const fetch = t.mock.method(globalThis, 'fetch', () => replies.shift());
  const poll = loadPanel(document.querySelector('section'));
  document.querySelector('button').click();
  pending.resolve(new Response(null, {status: 503}));
  await poll;
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(fetch.mock.calls.map(call => new URL(call.arguments[0]).pathname), ['/summary', '/layers', '/summary']);
  assert.equal(document.querySelector('section').textContent, 'Original');
  assert.match(outlet(), /Refresh incomplete/);
});

test('refresh while pausing waits for a new snapshot instead of accepting an older response', async t => {
  document.body.innerHTML = `${status}<p id="view-status"></p><button id="refresh-view">Refresh</button><button id="pause-view"></button>
    <div data-live data-source="/summary" data-events="refresh-view">Original</div>`;
  const pending = Promise.withResolvers();
  const current = Promise.withResolvers();
  const replies = [pending.promise, current.promise];
  const fetch = t.mock.method(globalThis, 'fetch', () => replies.shift());
  const panel = document.querySelector('[data-live]');
  const toggle = document.getElementById('pause-view');
  const refresh = document.getElementById('refresh-view');
  refresh.click();
  toggle.click();
  refresh.click();
  pending.resolve(new Response('Before pause'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(panel.textContent, 'Original');
  assert.equal(fetch.mock.callCount(), 2);
  assert.match(outlet(), /paused/);
  current.resolve(new Response('Requested snapshot'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(panel.textContent, 'Requested snapshot');
  assert.equal(outlet(), 'View refreshed.');
  panel.remove();
  toggle.click();
});

test('pause blocks polls and late readings across navigation; explicit refresh, safety and resume still work', async t => {
  let now = Date.parse('2026-01-02T03:04:05Z');
  t.mock.method(Date, 'now', () => now);
  const reading = `<span data-stale-after="45"><time data-sampled-at datetime="${new Date(now).toISOString()}"></time><span data-stale-badge hidden>Stale</span></span>`;
  const view = `${status}<p id="view-status"></p><button id="refresh-view">Refresh</button><button id="pause-view"></button>
    <div id="summary" data-live data-source="/summary" data-events="refresh-view">${reading}</div>
    <div id="safety" data-essential data-live data-source="/safety" data-events="refresh-view"></div>
    <div data-live data-source="/editable" data-events="refresh-view"><form data-unsaved><input value="draft"></form></div>`;
  document.body.innerHTML = view;
  mountPanels();
  const poll = Promise.withResolvers();
  const paths = [];
  t.mock.method(globalThis, 'fetch', async url => {
    paths.push(new URL(url).pathname);
    if (paths.length === 1) return poll.promise;
    return new Response(url.endsWith('/summary') ? reading : 'Verifying');
  });
  const inFlight = loadPanel(document.getElementById('summary'));
  document.getElementById('pause-view').click();
  now += 50000;
  poll.resolve(new Response('Late'));
  await inFlight;
  const safety = once(document, 'panel-complete');
  document.dispatchEvent(new Event('visibilitychange'));
  await safety;
  assert.deepEqual(paths, ['/summary', '/safety']);
  assert.equal(document.querySelector('time').textContent, 'Sampled 0s ago');
  assert.equal(document.getElementById('safety').textContent, 'Verifying');
  assert.match(document.getElementById('view-status').textContent, /paused at .+stale/);
  document.getElementById('refresh-view').click();
  await new Promise(resolve => setImmediate(resolve));
  assert.match(outlet(), /View refreshed/);
  assert.equal(document.querySelector('time').textContent, 'Sampled 50s ago');
  assert.equal(document.querySelector('[data-stale-badge]').hidden, false);
  assert.equal(document.querySelector('input').value, 'draft');
  leavePage();
  document.body.innerHTML = view;
  mountPanels();
  const toggle = document.getElementById('pause-view');
  assert.equal(toggle.textContent, 'Resume live updates');
  await loadPanel(document.getElementById('summary'));
  assert.deepEqual(paths, ['/summary', '/safety', '/summary', '/safety']);
  toggle.click();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(paths.slice(4), ['/summary', '/safety']);
  assert.equal(toggle.textContent, 'Pause live updates');
  assert.equal(outlet(), 'Live updates resumed.');
  assert.equal(window.sessionStorage.length, 0);
});
