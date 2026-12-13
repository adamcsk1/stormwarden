import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('older incident pages pause live refresh; returning to page zero resumes it', async t => {
  installDOM(t, '<section data-incident-list><span data-history-page="1"></span></section>');
  await import('../internal/app/web/static/history.js');
  const source = document.querySelector('section');
  function refresh() {
    const detail = {source, pause: ''};
    source.dispatchEvent(new CustomEvent('panel-request', {bubbles: true, detail}));
    return detail.pause;
  }
  assert.match(refresh(), /Older history is paused/);
  source.firstChild.dataset.historyPage = '0';
  assert.equal(refresh(), '');
});
