import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDOM} from './test-dom.mjs';

test('dashboard startup mounts readings and initializes router history', async t => {
  installDOM(t, `<time data-sampled-at datetime="${new Date().toISOString()}"></time>`);
  await import('../internal/app/web/static/dashboard.js');
  assert.match(document.querySelector('time').textContent, /^Sampled \d+s ago$/);
  assert.equal(history.state.dashboardEntry, 0);
  assert.equal(history.scrollRestoration, 'manual');
});
