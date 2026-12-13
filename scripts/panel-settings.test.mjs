import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('typing during a settings refresh protects the draft from that response and later polls', async t => {
  const window = installDOM(t, '<section data-source="/settings"><form><input name="note"></form></section>');
  const {loadPanel} = await import('../internal/app/web/static/panels.js');
  const card = document.querySelector('section');
  const input = card.querySelector('input');
  const response = Promise.withResolvers();
  const fetch = t.mock.method(globalThis, 'fetch', () => response.promise);
  const refresh = loadPanel(card);
  assert.equal(fetch.mock.callCount(), 1);
  input.value = 'unsaved note';
  input.dispatchEvent(new window.Event('input', {bubbles: true}));
  response.resolve(new Response('<form><input name="note" value="old note"></form>'));
  await refresh;
  await loadPanel(card);
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(card.querySelector('input'), input);
  assert.equal(input.value, 'unsaved note');
});

async function checkReturnDuringSave(t, saveFails) {
  installDOM(t, '<section data-source="/settings"><form action="/save"><input name="note" value="updated"></form></section>');
  const {leavePage, loadPanel} = await import('../internal/app/web/static/panels.js');
  const saved = Promise.withResolvers();
  const requests = [];
  let saveSignal;
  t.mock.method(globalThis, 'fetch', (url, options) => {
    requests.push(`${options.method} ${new URL(url).pathname}`);
    if (options.method === 'POST') {
      saveSignal = options.signal;
      return saved.promise;
    }
    return Promise.resolve(new Response(saveFails ? 'Previously saved settings' : 'Updated settings'));
  });
  const write = loadPanel(document.querySelector('form'));
  leavePage();
  document.body.innerHTML = '<section data-source="/settings">Loading settings</section>';
  const card = document.querySelector('section');
  const read = loadPanel(card);
  assert.equal(saveSignal.aborted, false);
  assert.deepEqual(requests, ['POST /save']);
  if (saveFails) saved.reject(new TypeError('Network unavailable'));
  else saved.resolve(new Response('Old form acknowledgement'));
  await Promise.all([write, read]);
  assert.deepEqual(requests, ['POST /save', 'GET /settings']);
  assert.equal(card.textContent, saveFails ? 'Previously saved settings' : 'Updated settings');
}

test('returning to settings waits for the pending save without resending or aborting it',
  t => checkReturnDuringSave(t, false));
test('returning after a rejected save loads the last saved settings without retrying the POST',
  t => checkReturnDuringSave(t, true));
