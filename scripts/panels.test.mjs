import assert from 'node:assert/strict';
import {test} from 'node:test';
import {once} from 'node:events';
import {installDOM} from './test-dom.mjs';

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
  installDOM(t, '<section data-initial data-source="/summary"><p class="loading">Loading</p></section>');
  Object.defineProperty(document, 'hidden', {value: false});
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const panel = document.querySelector('section');
  const responses = [new Response(null, {status: 503}), new Response('Live summary')];
  t.mock.method(globalThis, 'fetch', async () => responses.shift());
  await loadPanel(panel);
  assert.equal(panel.querySelector('.loading'), null);
  assert.match(panel.nextElementSibling.textContent, /Could not load this section/);
  const retry = panel.nextElementSibling.querySelector('button');
  retry.focus();
  const complete = once(document, 'panel-complete');
  retry.click();
  await complete;
  assert.equal(panel.textContent, 'Live summary');
  assert.equal(panel.nextElementSibling.hidden, true);
  assert.equal(document.activeElement, panel);
});

test('expired session preserves displayed values and offers sign-in instead of retry', async t => {
  installDOM(t, '<section data-source="/summary">Last reading</section>');
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  t.mock.method(globalThis, 'fetch', async () => new Response(null, {status: 401}));
  const panel = document.querySelector('section');
  await loadPanel(panel);
  assert.equal(panel.textContent, 'Last reading');
  const feedback = panel.nextElementSibling;
  assert.match(feedback.textContent, /Session expired/);
  assert.equal(feedback.querySelector('a').href, location.href);
  assert.equal(feedback.querySelector('button'), null);
});
